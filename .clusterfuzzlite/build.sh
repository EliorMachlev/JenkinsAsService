#!/bin/bash -eu
# Builds every .clusterfuzzlite/fuzz_*.py into $OUT (compile_python_fuzzer comes from the base image). The
# scripts under test are copied next to the targets, where the packed fuzzers can import them; nothing
# outside the standard library is needed. The published security.txt seeds its target's corpus.
cd "$SRC/JenkinsAsService"
cp .github/scripts/security_txt.py .github/scripts/pinned_tools.py \
  .github/scripts/audit_main_commits.py .github/scripts/check_dco.py .clusterfuzzlite/
for target in .clusterfuzzlite/fuzz_*.py; do
  compile_python_fuzzer "$target"
done
python3 - <<'EOF'
import os
import zipfile

# Two bytes for the fuzz target's clock (0x8000 = no shift), then the file.
data = b"\x00\x80" + open("docs/.well-known/security.txt", "rb").read()
with zipfile.ZipFile(os.path.join(os.environ["OUT"], "fuzz_security_txt_seed_corpus.zip"), "w") as seeds:
    seeds.writestr("security.txt", data)
EOF
