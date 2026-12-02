// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright © 2026 Lei Zhou

//! anchorstamp-reader: the report on evidence given file by file.
//!
//! Every input is named on the command line. The attestation key is the
//! operator's pinned key (DER `SubjectPublicKeyInfo`), never the bundle's
//! copy. Exit: 3 an input missing, unreadable or yielding nothing, and no
//! report; 1 a claim disagrees or a source is broken; 0 at least one
//! claim, every one corroborated, nothing broken, no gap and no input cut
//! partway; 2 otherwise.

use std::path::PathBuf;
use std::process::exit;

use anchorstamp_verify::DeclaredPath;
use demo_report::{ReaderId, ReaderInputs, exit_class, parse_hex, render_reader};

const USAGE: &str = "usage: anchorstamp-reader --claims <file> --k-bundle <dir> --ak <der> \
--scope <uid>[,<uid>...] [--nonce <hex>] [--s-stream <file>] [--path direct|relayed:<n>]";

fn fail(why: &str) -> ! {
    eprintln!("anchorstamp-reader: {why}");
    exit(3)
}

fn parse_path(v: &str) -> Option<DeclaredPath> {
    if v == "direct" {
        return Some(DeclaredPath::Direct);
    }
    let hops = v.strip_prefix("relayed:")?.parse().ok()?;
    Some(DeclaredPath::Relayed { hops })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut given: [Option<&String>; 7] = [None; 7];
    let names = ["--claims", "--k-bundle", "--ak", "--scope", "--nonce", "--s-stream", "--path"];
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let Some(slot) = names.iter().position(|n| n == flag) else { fail(USAGE) };
        let Some(value) = it.next() else { fail(USAGE) };
        if given[slot].replace(value).is_some() {
            fail(USAGE);
        }
    }
    let [Some(claims), Some(bundle), Some(ak), Some(scope), nonce, stream, path] = given else { fail(USAGE) };
    let scope: Option<Vec<u32>> = scope.split(',').map(|u| u.parse().ok()).collect();
    let Some(scope) = scope else { fail("--scope: not a list of uids") };
    let nonce = nonce.map(|v| parse_hex(v).unwrap_or_else(|| fail("--nonce: not hex")));
    let path = path.map_or(Some(DeclaredPath::Direct), |v| parse_path(v));
    let Some(path) = path else { fail("--path: not direct or relayed:<n>") };
    let input = ReaderInputs::read(
        &PathBuf::from(claims),
        &PathBuf::from(bundle),
        &PathBuf::from(ak),
        scope,
        nonce,
        stream.map(PathBuf::from).as_deref(),
        path,
    );
    let mut input = input.unwrap_or_else(|why| fail(&why));
    input.reader = ReaderId::of_self(env!("CARGO_BIN_NAME"));
    print!("{}", render_reader(&input));
    exit(exit_class(&input))
}
