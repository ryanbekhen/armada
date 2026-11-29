//! armada-pack: builds the runtime pack and what releases carry with it
//! from the pins in pack/lock.json (lib.rs). Run from the repository's
//! root (`make runtime-bundle`, `make runtime-licenses`, `make
//! runtime-sources`):
//!
//!     armada-pack bundle --arch amd64 --logger F --shim F --dns F --node F [--out F]
//!     armada-pack licenses --out DIR
//!     armada-pack sources --out DIR [--pointer FILE]
//!     armada-pack outdated

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use armada_pack::lock::{ARCHES, Artifact, LOCK_PATH, Lock};
use armada_pack::{elf, fetch, outdated, pack, untar};

const USAGE: &str = "usage:
  armada-pack bundle --arch amd64|arm64 --logger FILE --shim FILE --dns FILE --node FILE [--out FILE]
  armada-pack licenses --out DIR
  armada-pack sources --out DIR [--pointer FILE]
  armada-pack outdated   (exit 0: current and clean, 1: updates or upstream advisories, 2: an advisory a newer release fixes, 3: the check failed)
flags of every command: --lock FILE (default pack/lock.json), --cache DIR (default .cache)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("outdated") {
        return match Flags::parse(&args[1..], &[]).and_then(|f| check_outdated(&f)) {
            Ok(code) => ExitCode::from(code),
            Err(e) => {
                eprintln!("armada-pack: {e}");
                ExitCode::from(outdated::EXIT_ERROR)
            }
        };
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("armada-pack: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Flags(BTreeMap<String, String>);

impl Flags {
    fn parse(args: &[String], known: &[&str]) -> Result<Flags, String> {
        let mut m = BTreeMap::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let name = a
                .strip_prefix("--")
                .or_else(|| a.strip_prefix('-'))
                .ok_or_else(|| format!("unexpected argument {a:?}\n{USAGE}"))?;
            let (name, value) = match name.split_once('=') {
                Some((n, v)) => (n.to_string(), v.to_string()),
                None => (
                    name.to_string(),
                    it.next()
                        .ok_or_else(|| format!("flag needs an argument: -{name}"))?
                        .clone(),
                ),
            };
            if !known.contains(&name.as_str()) && name != "lock" && name != "cache" {
                return Err(format!("flag provided but not defined: -{name}\n{USAGE}"));
            }
            m.insert(name, value);
        }
        Ok(Flags(m))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    fn need(&self, name: &str, hint: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("--{name} is required{hint}"))
    }

    fn lock(&self) -> Result<Lock, String> {
        Lock::load(Path::new(self.get("lock").unwrap_or(LOCK_PATH)))
    }

    fn cache(&self) -> PathBuf {
        PathBuf::from(self.get("cache").unwrap_or(".cache"))
    }

    fn arch(&self) -> Result<&str, String> {
        let a = self.need("arch", "")?;
        if !ARCHES.contains(&a) {
            return Err(format!("unsupported architecture {a:?}"));
        }
        Ok(a)
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    match cmd.as_str() {
        "bundle" => bundle(&Flags::parse(
            rest,
            &["arch", "out", "logger", "shim", "dns", "node"],
        )?),
        "licenses" => licenses(&Flags::parse(rest, &["out"])?),
        "sources" => sources(&Flags::parse(rest, &["out", "pointer"])?),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        c => Err(format!("unknown command {c:?}\n{USAGE}")),
    }
}

/// outdated: the pins against their latest releases and the advisories
/// known for them, as a Markdown report on stdout; the exit code says
/// what it found (outdated::EXIT_*). GITHUB_TOKEN, when set, is used for
/// GitHub's API (a higher rate limit); OSV's API needs none.
fn check_outdated(f: &Flags) -> Result<u8, String> {
    let lock = f.lock()?;
    let cache = f.cache();
    let token = std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.is_empty());
    let files = |a: &Artifact, arch: &str| artifact_files(a, arch, &cache);
    let pins = outdated::collect(&lock, &files, token.as_deref())?;
    let queries = pins
        .iter()
        .flat_map(|p| outdated::osv_queries(p).into_keys())
        .collect();
    let osv = outdated::osv(&queries)?;
    let report = outdated::Report::build(&pins, &osv);
    print!("{}", report.render());
    let code = report.exit_code();
    eprintln!(
        "armada-pack outdated: {} pins, {} with a newer release, {} advisories a newer release fixes, {} upstream (exit {code})",
        report.rows.len(),
        report.rows.iter().filter(|r| r.update).count(),
        report.findings.iter().filter(|f| f.actionable).count(),
        report.findings.iter().filter(|f| !f.actionable).count()
    );
    Ok(code)
}

/// files: an artifact's files for arch, by their names in the pack.
fn artifact_files(
    a: &Artifact,
    arch: &str,
    cache: &Path,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let want = a
        .sha256
        .get(arch)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{}: no checksum for {arch}", a.name))?;
    let b = fetch::fetch(&a.url_for(arch), want, &cache.join("runtime"))
        .map_err(|e| format!("{}: {e}", a.name))?;
    if a.files.is_empty() {
        return Ok([(a.name.clone(), b)].into());
    }
    untar::members(&b, &a.files_for(arch), fetch::MAX_DOWNLOAD)
        .map_err(|e| format!("{}: {e}", a.name))
}

/// bundle: the runtime pack of one architecture. Armada's own programs first (each checked to be
/// an ELF program for arch), then every pinned artifact.
fn bundle(f: &Flags) -> Result<(), String> {
    let arch = f.arch()?;
    let lock = f.lock()?;
    let cache = f.cache();
    let out = f
        .get("out")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("build/pack/linux_{arch}.pack")));
    let mut files = BTreeMap::new();
    let mut versions = BTreeMap::new();
    for (flag, name, make) in [
        ("logger", "armada-log", "make logger"),
        ("shim", "armada-shim", "make shim"),
        ("dns", "armada-dns", "make dns"),
        ("node", "armada-node", "make node"),
    ] {
        let path = f.need(flag, &format!(": build it with {make}"))?;
        let b = std::fs::read(path).map_err(|e| format!("{flag}: {path}: {e}"))?;
        elf::check(&b, arch).map_err(|e| format!("{flag} {path}: {e}"))?;
        files.insert(name.to_string(), b);
        versions.insert(name.to_string(), "source".to_string());
    }
    for a in &lock.artifacts {
        let got = artifact_files(a, arch, &cache)?;
        versions.insert(a.name.clone(), a.version.clone());
        files.extend(got);
    }
    if files.len() > pack::MAX_PACK_FILES {
        return Err(format!(
            "{} files, a pack holds at most {}",
            files.len(),
            pack::MAX_PACK_FILES
        ));
    }
    for (n, b) in &files {
        if b.len() as u64 > pack::MAX_FILE_SIZE {
            return Err(format!("{n}: larger than {} bytes", pack::MAX_FILE_SIZE));
        }
    }
    let p = pack::pack(arch, &versions, &files)?;
    if let Some(dir) = out.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&out, &p).map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "{}: {} files, {:.1} MB, sha256 {}",
        out.display(),
        files.len(),
        p.len() as f64 / (1 << 20) as f64,
        &fetch::sum_hex(&p)[..16]
    );
    Ok(())
}

/// licenses: the license texts the sources of the pinned programs name
/// (crun's, ADR 0056), into DIR/<name>@<version>/, for the release
/// archives' licenses/runtime.
fn licenses(f: &Flags) -> Result<(), String> {
    let lock = f.lock()?;
    let cache = f.cache();
    let out = PathBuf::from(f.need("out", "")?);
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let programs = source_licenses(&lock, &cache, &out)?;
    write_programs_index(&out)?;
    println!(
        "{}: license texts from the sources of {programs} pinned programs",
        out.display()
    );
    Ok(())
}

/// PROGRAMS.txt at the top of DIR: every license file written below it, as
/// `<name>@<version>/<file>`. Release archives carry DIR as
/// licenses/runtime, and a file at its top keeps the programs' directories
/// in the archive (GoReleaser maps a glob's files relative to their longest
/// common prefix).
fn write_programs_index(out: &std::path::Path) -> Result<(), String> {
    let mut lines = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(out)
        .map_err(|e| format!("{}: {e}", out.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    for d in &dirs {
        let mut files: Vec<_> = std::fs::read_dir(out.join(d))
            .map_err(|e| format!("{}/{d}: {e}", out.display()))?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        lines.extend(files.into_iter().map(|f| format!("{d}/{f}")));
    }
    let text = format!(
        "License texts of the runtime pack's programs, from their pinned sources:\n\n{}\n",
        lines.join("\n")
    );
    std::fs::write(out.join("PROGRAMS.txt"), text)
        .map_err(|e| format!("{}/PROGRAMS.txt: {e}", out.display()))
}

/// The license files the sources of the artifacts that ship them name
/// (crun's, ADR 0056), each source checked against its pin, into
/// DIR/<name>@<version>/; how many artifacts had any.
fn source_licenses(lock: &Lock, cache: &Path, out: &Path) -> Result<usize, String> {
    let mut n = 0;
    for a in &lock.artifacts {
        let mut found = 0;
        for src in a.sources.iter().filter(|s| !s.licenses.is_empty()) {
            let b = fetch::fetch(&src.url, &src.sha256, &cache.join("sources"))
                .map_err(|e| format!("{} source {}: {e}", a.name, src.file))?;
            let files = untar::members(&b, &src.licenses, fetch::MAX_DOWNLOAD)
                .map_err(|e| format!("{} source {}: {e}", a.name, src.file))?;
            let dir = out.join(a.license_dir());
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            for (name, body) in files {
                pack::check_name(&name)?;
                std::fs::write(dir.join(&name), body)
                    .map_err(|e| format!("{}/{name}: {e}", dir.display()))?;
                found += 1;
            }
        }
        if found > 0 {
            n += 1;
        }
    }
    Ok(n)
}

/// sources: the source releases carry for the runtime pack, in one asset
/// of its own (ADR 0056): the complete corresponding source of every
/// artifact that names one (crun's release tarball and the build files its
/// static programs are built with) into DIR/<name>-<version>/, and the
/// source of every library linked into the pack's static programs (each
/// source tarball, the patches applied, and the build files) into
/// DIR/libs/<name>-<version>/, each file checked against its pin, with
/// SOURCES.txt naming each file, its SHA-256, and where it came from. A
/// file two libraries share (an upstream tarball) is written once and
/// hard-linked, so the asset's tar holds it once. --pointer FILE writes
/// what the release archives carry instead: where the asset is and what
/// it holds.
fn sources(f: &Flags) -> Result<(), String> {
    let lock = f.lock()?;
    lock.check_libraries()?;
    let cache = f.cache();
    let out = PathBuf::from(f.need("out", "")?);
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut wanted: Vec<(String, String, &armada_pack::lock::Source)> = Vec::new();
    for a in &lock.artifacts {
        for src in &a.sources {
            wanted.push((a.name.clone(), a.source_dir(), src));
        }
    }
    for l in &lock.libraries {
        for src in &l.sources {
            wanted.push((format!("{} {}", l.name, l.version), l.source_dir(), src));
        }
    }
    let mut index = String::new();
    let mut written: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (owner, dir, src) in wanted {
        pack::check_name(&src.file).map_err(|e| format!("{owner}: {e}"))?;
        let rel = format!("{dir}/{}", src.file);
        if !seen.insert(rel.clone()) {
            return Err(format!("{owner}: {rel} twice"));
        }
        let to = out.join(&rel);
        if let Some(p) = to.parent() {
            std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        match written.get(&src.sha256) {
            Some(first) => {
                std::fs::hard_link(first, &to).map_err(|e| format!("{}: {e}", to.display()))?
            }
            None => {
                let b = fetch::fetch(&src.url, &src.sha256, &cache.join("sources"))
                    .map_err(|e| format!("{owner} source {}: {e}", src.file))?;
                std::fs::write(&to, &b).map_err(|e| format!("{}: {e}", to.display()))?;
                written.insert(src.sha256.clone(), to.clone());
            }
        }
        index.push_str(&format!("{rel} {} {}\n", src.sha256, src.url));
    }
    std::fs::write(out.join("SOURCES.txt"), &index).map_err(|e| e.to_string())?;
    if let Some(p) = f.get("pointer") {
        std::fs::write(p, pointer(&index)).map_err(|e| format!("{p}: {e}"))?;
    }
    println!(
        "{}: {} source files ({} distinct)",
        out.display(),
        seen.len(),
        written.len()
    );
    Ok(())
}

/// The asset the runtime pack's sources ship in, on the release page of
/// the release whose archives carry the pack.
const SOURCES_ASSET: &str = "armada_<version>_runtime-sources.tar.gz";

/// pointer: what full Linux release archives carry in place of the
/// sources (licenses/runtime/SOURCES.txt): the asset that holds them and
/// every file in it with its SHA-256 and address.
fn pointer(index: &str) -> String {
    format!(
        "The source of the runtime pack's programs and of the libraries linked into\n\
         them (crun's complete corresponding source, and glibc, libseccomp, libcap,\n\
         json-c, libcriu, and protobuf-c as crun and tini were built with them)\n\
         is not in this archive. It is the release asset\n\
         \n    {SOURCES_ASSET}\n\n\
         on the same release page as this archive, the same <version>:\n\
         \n    https://github.com/ryanbekhen/armada/releases/download/v<version>/{SOURCES_ASSET}\n\n\
         checksums.txt lists its SHA-256, and cosign signs checksums.txt. It holds\n\
         these files under source/runtime/ (path, SHA-256, where it came from), and\n\
         THIRD_PARTY_NOTICES.md says which program links which library:\n\n{index}"
    )
}
