#![forbid(unsafe_code)]
//! SigmaOS-dm-verity — dm-verity image management CLI.
//!
//! Commands:
//!   verity spec save <name> --data D --hash H [--alg A] [--root-hash HEX]
//!                    [--salt HEX] [--data-block N] [--hash-block N]
//!                    [--data-blocks N] [--hash-start N] [--fec DEV]
//!   verity spec show <name>
//!   verity spec list
//!   verity spec rm <name>
//!   verity format <name|->            — veritysetup format (needs spec)
//!   verity verify <name>              — veritysetup verify
//!   verity dump <data> <hash>         — veritysetup dump
//!   verity create <name> <dm-name> <sectors>
//!   verity status <dm-name>
//!   verity table <dm-name>
//!   verity remove <dm-name>
//!
//! Specs live in $SIGMAOS_DMV_CONF_DIR or XDG config sigmaos/dm-verity.

use std::process::ExitCode;

use dm_verity::{
    conf_dir, dm_create, dm_remove, dm_status, dm_table_of, list_specs, load_spec, save_spec,
    spec_to_conf, veritysetup, veritysetup_dump, HashAlg, VeritySpec,
};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-dm-verity: {msg}");
    ExitCode::FAILURE
}

const USAGE: &str = "usage: sigmaos-dm-verity <command>\n\
         \n\
         commands:\n\
         \x20 spec save <name> --data D --hash H [options]\n\
         \x20 spec show <name>\n\
         \x20 spec list\n\
         \x20 spec rm <name>\n\
         \x20 format <spec-name>\n\
         \x20 verify <spec-name>\n\
         \x20 dump <data> <hash>\n\
         \x20 create <spec-name> <dm-name> <sectors>\n\
         \x20 status <dm-name>\n\
         \x20 table <dm-name>\n\
         \x20 remove <dm-name>";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn parse_spec_args(rest: &[String]) -> Result<VeritySpec, String> {
    let mut spec = VeritySpec {
        data: String::new(),
        hash: String::new(),
        alg: HashAlg::Sha256,
        root_hash: String::new(),
        salt: String::new(),
        data_block: 4096,
        hash_block: 4096,
        data_blocks: 0,
        hash_start: 0,
        fec: None,
    };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let val = |it: &mut std::slice::Iter<String>| -> Result<String, String> {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} requires a value"))
        };
        match a.as_str() {
            "--data" => spec.data = val(&mut it)?,
            "--hash" => spec.hash = val(&mut it)?,
            "--alg" => {
                let v = val(&mut it)?;
                spec.alg = HashAlg::parse(&v).ok_or_else(|| format!("unknown alg {v:?}"))?
            }
            "--root-hash" => spec.root_hash = val(&mut it)?,
            "--salt" => spec.salt = val(&mut it)?,
            "--data-block" => {
                spec.data_block = val(&mut it)?.parse().map_err(|_| "bad --data-block")?
            }
            "--hash-block" => {
                spec.hash_block = val(&mut it)?.parse().map_err(|_| "bad --hash-block")?
            }
            "--data-blocks" => {
                spec.data_blocks = val(&mut it)?.parse().map_err(|_| "bad --data-blocks")?
            }
            "--hash-start" => {
                spec.hash_start = val(&mut it)?.parse().map_err(|_| "bad --hash-start")?
            }
            "--fec" => spec.fec = Some(val(&mut it)?),
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(spec)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        help();
    }
    let Some((cmd, rest)) = args.split_first() else {
        usage();
    };
    let dir = conf_dir();
    match cmd.as_str() {
        "spec" => {
            let Some((sub, rest)) = rest.split_first() else {
                return fail("usage: spec <save|show|list|rm>");
            };
            match sub.as_str() {
                "save" => {
                    let Some(name) = rest.first() else {
                        return fail("usage: spec save <name> --data D --hash H [...]");
                    };
                    let spec = match parse_spec_args(&rest[1..]) {
                        Ok(s) => s,
                        Err(e) => return fail(e),
                    };
                    match save_spec(&dir, name, &spec) {
                        Ok(p) => {
                            println!("saved {}", p.display());
                            print!("{}", spec_to_conf(&spec));
                            ExitCode::SUCCESS
                        }
                        Err(e) => fail(e),
                    }
                }
                "show" => {
                    let Some(name) = rest.first() else {
                        return fail("usage: spec show <name>");
                    };
                    match load_spec(&dir, name) {
                        Ok(s) => {
                            print!("{}", spec_to_conf(&s));
                            ExitCode::SUCCESS
                        }
                        Err(e) => fail(e),
                    }
                }
                "list" => match list_specs(&dir) {
                    Ok(names) => {
                        for n in names {
                            println!("{n}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                "rm" => {
                    let Some(name) = rest.first() else {
                        return fail("usage: spec rm <name>");
                    };
                    if name.contains('/') || name.contains("..") {
                        return fail(format!("invalid spec name {name:?}"));
                    }
                    let p = dir.join(format!("{name}.conf"));
                    match std::fs::remove_file(&p) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(e) => fail(format!("{}: {e}", p.display())),
                    }
                }
                _ => fail("spec subcommand must be save|show|list|rm"),
            }
        }
        "format" | "verify" => {
            let Some(name) = rest.first() else {
                return fail(format!("usage: {cmd} <spec-name>"));
            };
            let spec = match load_spec(&dir, name) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            match cmd.as_str() {
                "format" => match veritysetup(&spec, "format") {
                    Ok(_) => {
                        println!("formatted {}", spec.data);
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                _ => {
                    // verify needs the root hash as a positional arg.
                    let mut args = spec.veritysetup_args("verify");
                    args.push(spec.root_hash.clone());
                    match dm_verity_run(&args) {
                        Ok(_) => {
                            println!("verified {}", spec.data);
                            ExitCode::SUCCESS
                        }
                        Err(e) => fail(e),
                    }
                }
            }
        }
        "dump" => {
            let (Some(d), Some(h)) = (rest.first(), rest.get(1)) else {
                return fail("usage: dump <data> <hash>");
            };
            match veritysetup_dump(d, h) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "create" => {
            let (Some(name), Some(dm), Some(sec)) = (rest.first(), rest.get(1), rest.get(2)) else {
                return fail("usage: create <spec-name> <dm-name> <sectors>");
            };
            let spec = match load_spec(&dir, name) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            let Ok(sectors) = sec.parse::<u64>() else {
                return fail("sectors must be an integer");
            };
            match dm_create(dm, &spec, sectors) {
                Ok(_) => {
                    println!("created dm device {dm}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "status" => {
            let Some(dm) = rest.first() else {
                return fail("usage: status <dm-name>");
            };
            match dm_status(dm) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "table" => {
            let Some(dm) = rest.first() else {
                return fail("usage: table <dm-name>");
            };
            match dm_table_of(dm) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "remove" => {
            let Some(dm) = rest.first() else {
                return fail("usage: remove <dm-name>");
            };
            match dm_remove(dm) {
                Ok(_) => {
                    println!("removed {dm}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => usage(),
    }
}

fn dm_verity_run(args: &[String]) -> Result<String, String> {
    dm_verity::veritysetup_run(args)
}
