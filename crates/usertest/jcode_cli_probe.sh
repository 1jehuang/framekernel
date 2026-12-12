# Run inside the restored worker workspace, not on the host.
set -eu
/bin/python3 -I -S -B -c 'with open("proof.txt") as src, open("derived.txt", "w") as dst: dst.write(src.read().upper())'
/bin/git init -q --template= -b main
/bin/git add -- derived.txt
/bin/git show :derived.txt > indexed.txt
/bin/node --jitless -e '
const fs = require("node:fs/promises");
Promise.all(["proof.txt", "indexed.txt"].map(p => fs.readFile(p, "utf8"))).then(([input, indexed]) => {
    if (indexed !== input.toUpperCase()) throw Error("index mismatch");
    process.stdout.write("cli-roundtrip:" + indexed);
})' 2> node-stderr.txt || { while IFS= read -r line; do echo "$line" >&2; done < node-stderr.txt; exit 1; }
