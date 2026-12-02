// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright © 2026 Lei Zhou

//! `anchorstamp-reader` on the conformance vectors' signed evidence: each
//! exit class, the statements, and the inputs it refuses.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anchorstamp_observe_audit::emit::{Chain, exe_digest, frame};
use anchorstamp_observe_audit::parse::{Arch, Exec};
use demo_report::*;

const VECTORS: &str = include_str!("../../../verify/vectors/vectors-b.txt");

fn hex(s: &str) -> Vec<u8> {
    parse_hex(s).unwrap()
}

/// The lines of one vector, split at the first space.
fn vector(name: &str) -> Vec<(String, String)> {
    let start = VECTORS.find(&format!("vector {name}\n")).unwrap();
    VECTORS[start..]
        .lines()
        .take_while(|l| *l != "end")
        .map(|l| l.split_once(' ').unwrap_or((l, "")))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

struct Case {
    dir: PathBuf,
}

fn scratch(tag: &str) -> PathBuf {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("reader-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(d.join("bundle")).unwrap();
    d
}

fn case(name: &str) -> Case {
    let v = vector(name);
    let one = |k: &str| v.iter().find(|(n, _)| n == k).map(|(_, x)| x.clone());
    let dir = scratch(name);
    let b = dir.join("bundle");
    let write = |p: &str, bytes: &[u8]| std::fs::write(b.join(p), bytes).unwrap();
    write("ima.bin", &hex(&one("list").unwrap()));
    write("boot_id", format!("{}\n", one("boot").unwrap()).as_bytes());
    write("interval", format!("{}\n", one("interval").unwrap()).as_bytes());
    write("ak.pem", b"not the pinned key\n");
    for (n, q) in v.iter().filter(|(k, _)| k == "quote").map(|(_, q)| q).enumerate() {
        let p: Vec<&str> = q.split(' ').collect();
        write(&format!("quote-{}.msg", n + 1), &hex(p[0]));
        write(&format!("quote-{}.sig", n + 1), &hex(p[1]));
        write(&format!("pcr7-{}.bin", n + 1), &hex(p[2]));
    }
    std::fs::write(dir.join("ak.der"), hex(&one("ak").unwrap())).unwrap();
    let claim = one("claim").filter(|c| c != "local").map_or(vec![], |c| frame(&hex(&c)));
    std::fs::write(dir.join("claims.bin"), claim).unwrap();
    Case { dir }
}

impl Case {
    fn run(&self, more: &[&str]) -> Output {
        let p = |f: &str| self.dir.join(f).display().to_string();
        Command::new(env!("CARGO_BIN_EXE_anchorstamp-reader"))
            .args(["--claims", &p("claims.bin"), "--k-bundle", &p("bundle"), "--ak", &p("ak.der")])
            .args(["--scope", "1001"])
            .args(if more.contains(&"--path") { &[][..] } else { &["--path", "direct"][..] })
            .args(more)
            .output()
            .unwrap()
    }

    fn refused(&self, why: &str) {
        let o = self.run(&[]);
        assert_eq!(o.status.code(), Some(3), "{why}");
        assert!(o.stdout.is_empty(), "{why}: output on stdout");
        assert!(!o.stderr.is_empty(), "{why}: no reason given");
    }
}

fn text(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

const NONCE: &str = "22222222222222222222222222222222";
const EARLIER: &str = "11111111111111111111111111111111";

#[test]
fn every_exit_class() {
    for (name, code, words) in [
        ("w01", 0, "K: CORROBORATED"),
        ("w02", 1, "CONTRADICTED (subject mismatch)"),
        ("w03", 1, "CONTRADICTED (unobserved)"),
        ("w13", 1, "Evidence broken ("),
        ("w04", 2, "K: NOTHING TO COMPARE"),
        ("w05", 2, "K: NOT COVERED"),
    ] {
        let o = case(name).run(&["--nonce", NONCE]);
        assert_eq!(o.status.code(), Some(code), "{name}");
        let t = text(&o);
        assert!(t.contains(words), "{name}: {t}");
        assert!(t.contains(OUTSIDE_READER), "{name}");
    }
    let c = case("w01");
    std::fs::write(c.dir.join("claims.bin"), b"").unwrap();
    assert_eq!(c.run(&[]).status.code(), Some(2), "no claims is never success");
}

#[test]
fn a_broken_source_gets_no_completeness_statement() {
    let t = text(&case("w13").run(&["--nonce", NONCE]));
    assert!(t.contains("no completeness statement is made."), "{t}");
    for s in ["was removed or altered", NO_QUOTE, NO_LOSS, "counted as lost", NONCE_LAST] {
        assert!(!t.contains(s), "{s}");
    }
}

#[test]
fn the_bound_and_the_four_nonce_cases() {
    let c = case("w01");
    let t = text(&c.run(&["--nonce", NONCE]));
    assert!(t.contains("Nothing recorded before the last matching quote (TPM clock 200000) was removed or altered."), "{t}");
    assert!(t.contains(NONCE_LAST), "{t}");
    assert!(t.contains(KERNEL_CODE) && t.contains(LOCAL_PIN) && t.contains(SCOPE_DECLARED));
    let t = text(&c.run(&["--nonce", EARLIER]));
    assert!(t.contains("A quote over the relying party's nonce covers entries up to "), "{t}");
    assert!(!t.contains(NONCE_LAST));
    assert!(text(&c.run(&["--nonce", "ff"])).contains(NONCE_UNQUOTED));
    assert!(text(&c.run(&[])).contains(NONCE_NONE));
}

#[test]
fn no_quote_and_a_quoteless_bundle() {
    let c = case("w01");
    for n in 1..=2 {
        for f in [format!("quote-{n}.msg"), format!("quote-{n}.sig"), format!("pcr7-{n}.bin")] {
            std::fs::remove_file(c.dir.join("bundle").join(f)).unwrap();
        }
    }
    let t = text(&c.run(&[]));
    assert!(t.contains(NO_QUOTE) && t.contains(KERNEL_CODE_NO_QUOTE), "{t}");
    assert!(!t.contains(KERNEL_CODE) && !t.contains("PCR 7 (quoted"), "{t}");
}

#[test]
fn inputs_are_identified() {
    let c = case("w01");
    let t = text(&c.run(&[]));
    assert!(t.contains("reader (self-stated, not evidence): anchorstamp-reader "), "{t}");
    for f in ["claims.bin", "ima.bin", "quote-2.sig", "pcr7-1.bin", "boot_id", "interval", "ak.der"] {
        assert!(t.lines().any(|l| l.starts_with("  input SHA-256 ") && l.ends_with(f)), "{f}: {t}");
    }
    assert!(t.contains("attestation key fingerprint"));
    assert!(!t.contains("ak.pem"), "the bundle's own key is never read");
    let t = text(&c.run(&["--path", "relayed:2"]));
    assert!(t.contains("relayed, 2 hops"), "{t}");
}

#[test]
fn unusable_inputs_give_no_report() {
    for f in ["claims.bin", "ak.der", "bundle/ima.bin", "bundle/boot_id", "bundle/interval", "bundle/quote-2.sig"] {
        let c = case("w01");
        std::fs::remove_file(c.dir.join(f)).unwrap();
        c.refused(&format!("{f} missing"));
    }
    for (f, bytes) in [
        ("ak.der", &b"not a key"[..]),
        ("claims.bin", &[0, 0, 0, 9, 1][..]),
        ("bundle/ima.bin", &[13, 0, 0][..]),
        ("bundle/boot_id", b"x"),
        ("bundle/interval", b"x"),
    ] {
        let c = case("w01");
        std::fs::write(c.dir.join(f), bytes).unwrap();
        c.refused(&format!("{f} unparsable"));
    }
    let c = case("w01");
    for bad in [&["--nonce", "1"][..], &["--path", "sideways"], &["--scope", "1"], &["--other", "1"], &["--nonce"]] {
        let o = c.run(bad);
        assert_eq!(o.status.code(), Some(3), "{bad:?}");
        assert!(o.stdout.is_empty());
    }
    let p = |f: &str| c.dir.join(f).display().to_string();
    let o = Command::new(env!("CARGO_BIN_EXE_anchorstamp-reader"))
        .args(["--claims", &p("claims.bin"), "--k-bundle", &p("bundle"), "--ak", &p("ak.der"), "--scope", "1001"])
        .output()
        .unwrap();
    assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 0), "the path has no default");
    let o = Command::new(env!("CARGO_BIN_EXE_anchorstamp-reader")).output().unwrap();
    assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 0));
}

#[test]
fn a_software_stream_is_read_and_refused_like_the_rest() {
    let c = case("w01");
    let s = c.dir.join("s.bin");
    std::fs::write(&s, b"").unwrap();
    assert_eq!(c.run(&["--s-stream", s.to_str().unwrap()]).status.code(), Some(3));
    std::fs::write(&s, [0, 0, 0, 1, 7]).unwrap();
    let t = text(&c.run(&["--s-stream", s.to_str().unwrap()]));
    assert!(t.contains("sources: S (stream), K (bundle)"), "{t}");
    std::fs::write(&s, [0, 0, 0, 9, 1]).unwrap();
    assert_eq!(c.run(&["--s-stream", s.to_str().unwrap()]).status.code(), Some(3));
}

// ---- one fixture per exit rule --------------------------------------------

const BOOT: [u8; 16] = [0xb0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// The claim of every vector used here: pid 4242, [2000, 3000].
fn claimed_exec() -> Exec {
    Exec {
        time_ms: 0,
        serial: 0,
        arch: Arch::X86_64,
        syscall: 59,
        pid: 4242,
        ppid: 1,
        exe: b"/usr/bin/true".to_vec(),
        line_truncated: false,
    }
}

/// A stream that agrees with that claim.
fn agreeing() -> Vec<u8> {
    let mut c = Chain::new([0x11; 16]);
    let mut s = frame(&c.instance_start(BOOT, 1000, 100));
    s.extend(frame(&c.exec(&claimed_exec(), 2400, 2500)));
    s
}

fn with_stream(c: &Case, s: &[u8]) -> Output {
    let p = c.dir.join("s.bin");
    std::fs::write(&p, s).unwrap();
    c.run(&["--s-stream", p.to_str().unwrap()])
}

fn exits(o: &Output, code: i32, words: &[&str]) {
    let t = text(o);
    assert_eq!(o.status.code(), Some(code), "{t}");
    for w in words {
        assert!(t.contains(w), "missing {w}: {t}");
    }
}

fn append(c: &Case, f: &str, bytes: &[u8]) {
    let mut b = std::fs::read(c.dir.join(f)).unwrap();
    b.extend_from_slice(bytes);
    std::fs::write(c.dir.join(f), b).unwrap();
}

#[test]
fn a_kernel_gap_is_2() {
    exits(&case("w12").run(&[]), 2, &["gaps 1, forks 0", "breaks 0"]);
}

#[test]
fn a_software_break_is_1() {
    // the start record of one chain before the exec of another
    let mut other = Chain::new([0x11; 16]);
    let start = frame(&other.instance_start(BOOT, 1001, 100));
    let mut s = start.clone();
    s.extend(&agreeing()[start.len()..]);
    exits(&with_stream(&case("w01"), &s), 1, &["chain breaks 1", "K: CORROBORATED"]);
}

/// One record of a load, as a measurement list entry.
fn entry(kind: u8, seq: u64, body: &[u8]) -> Vec<u8> {
    let mut r = b"ASX2".to_vec();
    r.push(kind);
    r.extend_from_slice(&seq.to_le_bytes());
    r.extend_from_slice(&[0x4c; 16]);
    r.extend_from_slice(body);
    let mut dng = b"sha256:\0".to_vec();
    dng.extend_from_slice(&exe_digest(&r));
    let mut t = Vec::new();
    for f in [&dng[..], b"exec\0", &r] {
        t.extend_from_slice(&u32::try_from(f.len()).unwrap().to_le_bytes());
        t.extend_from_slice(f);
    }
    let mut out = 13u32.to_le_bytes().to_vec();
    out.extend_from_slice(&[0; 20]);
    out.extend_from_slice(&7u32.to_le_bytes());
    out.extend_from_slice(b"ima-buf");
    out.extend_from_slice(&u32::try_from(t.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&t);
    out
}

fn lost(count: u64) -> Vec<u8> {
    [count, 1500, 1600].iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn a_kernel_fork_is_1() {
    let c = case("w01");
    let mut load = 2u16.to_le_bytes().to_vec();
    load.extend_from_slice(&1000u64.to_le_bytes());
    let mut list = entry(2, 0, &load);
    list.extend(entry(5, 1, &1100u64.to_le_bytes()));
    list.extend(entry(3, 2, &lost(1)));
    list.extend(entry(3, 2, &lost(2))); // a second record with one seq
    std::fs::write(c.dir.join("bundle/ima.bin"), list).unwrap();
    for n in 1..=2 {
        for f in [format!("quote-{n}.msg"), format!("quote-{n}.sig"), format!("pcr7-{n}.bin")] {
            std::fs::remove_file(c.dir.join("bundle").join(f)).unwrap();
        }
    }
    exits(&c.run(&[]), 1, &["gaps 0, forks 1", "Evidence broken (load 4c4c4c4c: two distinct records with one seq"]);
}

#[test]
fn disagreement_on_one_source_is_1_beside_agreement_on_the_other() {
    exits(&with_stream(&case("w02"), &agreeing()), 1, &["S: CORROBORATED", "K: CONTRADICTED (subject mismatch)"]);
}

#[test]
fn agreement_on_the_software_source_alone_is_0() {
    exits(&with_stream(&case("w04"), &agreeing()), 0, &["S: CORROBORATED", "K: NOTHING TO COMPARE", "breaks 0"]);
}

#[test]
fn zero_claims_is_2() {
    let c = case("w01");
    std::fs::write(c.dir.join("claims.bin"), b"").unwrap();
    exits(&c.run(&[]), 2, &["claims (0)"]);
}

#[test]
fn a_cut_measurement_list_is_a_report_and_2() {
    let c = case("w01");
    append(&c, "bundle/ima.bin", &[13, 0, 0]);
    exits(&c.run(&[]), 2, &["measurement list unreadable after entry", "K: ", "statements"]);
}

#[test]
fn a_cut_claims_file_is_a_report_and_2() {
    let c = case("w01");
    append(&c, "claims.bin", &[0, 0, 0, 9, 1]);
    exits(&c.run(&[]), 2, &["claims file unreadable after record 1", "K: CORROBORATED"]);
}
