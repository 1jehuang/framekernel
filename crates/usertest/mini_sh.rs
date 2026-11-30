//! Real `std` Rust + `musl` libc mini-shell (`echo`, `pwd`, `mkdir`, `ls`, `cat`, `rm`)
//! executing a multi-command script in Ring 3 on `rust-kernel`.

use std::fs;
use std::path::Path;

fn run_cmd(line: &str) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return;
    }
    match parts[0] {
        "echo" => {
            println!("{}", parts[1..].join(" "));
        }
        "pwd" => {
            let cwd = std::env::current_dir().unwrap();
            println!("{}", cwd.display());
        }
        "mkdir" => {
            fs::create_dir(parts[1]).unwrap();
        }
        "write" => {
            fs::write(parts[1], parts[2..].join(" ")).unwrap();
        }
        "cat" => {
            let s = fs::read_to_string(parts[1]).unwrap();
            println!("{s}");
        }
        "ls" => {
            let mut entries: Vec<String> = fs::read_dir(parts[1])
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            entries.sort();
            println!("{}", entries.join(" "));
        }
        "rm" => {
            fs::remove_file(parts[1]).unwrap();
            assert!(!Path::new(parts[1]).exists());
        }
        other => panic!("unknown command: {other}"),
    }
}

fn main() {
    let script = [
        "echo [mini-sh] starting Ring 3 std shell script",
        "pwd",
        "mkdir /workspace/sh_dir",
        "write /workspace/sh_dir/note.txt hello from ring3 shell",
        "cat /workspace/sh_dir/note.txt",
        "ls /workspace/sh_dir",
        "rm /workspace/sh_dir/note.txt",
        "echo [mini-sh] all 7 shell commands passed!",
    ];
    for line in script {
        run_cmd(line);
    }
}
