#!/bin/sh
# 下载并校验实验 2A 的题目附件。
# 固定到上游提交，避免 master 变动导致内容漂移。
set -eu

REPO_COMMIT=18d67d158d0729fca20597723c763f475f7968cd
BASE="https://raw.githubusercontent.com/ctf-wiki/ctf-challenges/${REPO_COMMIT}"

fetch() {
    url=$1
    out=$2
    expected=$3

    mkdir -p "$(dirname "$out")"
    printf '[*] %s\n' "$out"
    curl -L --fail --silent --show-error -o "$out" "$url"
    actual=$(sha256sum "$out" | awk '{print $1}')
    if [ "$actual" != "$expected" ]; then
        printf '[!] SHA-256 mismatch: %s\n    expected %s\n    actual   %s\n' \
            "$out" "$expected" "$actual" >&2
        exit 1
    fi
    chmod +x "$out" 2>/dev/null || true
}

# 32 位基础题
fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2text/bamboofox-ret2text/ret2text" \
    cases/ret2text/target/ret2text \
    edf54bc12bb24c98527541034f447569b432e49433f386ec066b9c8b9435e2c5

fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2shellcode/ret2shellcode-example/ret2shellcode" \
    cases/ret2shellcode/target/ret2shellcode \
    ef0b9645c0c5609d88865f831bf2deeb3ab96348ef48fe369f14c8725b17152d

fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2syscall/bamboofox-ret2syscall/rop" \
    cases/ret2syscall/target/rop \
    d0886c2165237b999c74266dae44eeb1e206c7f4deeb25687b20e95b830d86fe

fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc1/ret2libc1" \
    cases/ret2libc1/target/ret2libc1 \
    c5603c89e49279a685d515b16721a7a219e8c4b99884aa6ae1a7899619389344

fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc2/ret2libc2" \
    cases/ret2libc2/target/ret2libc2 \
    dbad0d8698945060f287b6ffc685c6bb9802a6da04064e22af94771fad08b238

# ret2libc3 与附带 libc
fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc3/ret2libc3" \
    cases/ret2libc3/target/ret2libc3 \
    f3683777aae2eb2851f94abd00ebfb9def8eadaeac93fbafb06cbeb274003814
fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc3/libc.so" \
    cases/ret2libc3/target/libc.so \
    e57fa6bf382a5c8d20895a434317f3f6767e7f5b6485bc47970bd9a1cc5d471d

# ret2csu 与附带 libc（libc.so 与 libc.so.6 内容相同）
fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2__libc_csu_init/hitcon-level5/level5" \
    cases/ret2csu/target/level5 \
    16c4c3a872b2cf50dfead622fee7f2087fe5472882a8179dc67eda7b7c2e7ab6
fetch "$BASE/pwn/linux/user-mode/stackoverflow/ret2__libc_csu_init/hitcon-level5/libc.so" \
    cases/ret2csu/target/libc.so \
    4cd1a422a9aafcdcb1931ac8c47336384554727f57a02c59806053a4693f1c71
cp cases/ret2csu/target/libc.so cases/ret2csu/target/libc.so.6

printf '\n[+] all targets downloaded and verified\n'
