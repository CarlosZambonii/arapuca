// Parity with real bash, case by case.
//
// Each row is a script, with the stdout, stderr and exit status that real
// bash gave for it when run as `bash -c` (GNU bash 5.2.21; the persona is
// 5.1.16, and none of these cases differ between the two). The fake shell must
// give exactly the same three things through its one shot path, which is how
// an SSH exec request runs. A bot that checks its own output sees no
// difference, and this table is how that stays true.
//
// The scripts were written for this table and only exercise the shell itself:
// arithmetic, quoting, expansion, control flow, builtins and redirection. To
// add a case, run it through `bash --norc --noprofile -c` in an empty
// directory and copy the three results here.

#include <arapuca/ssh/shell.hpp>

#include <gtest/gtest.h>

#include <array>
#include <string>

namespace {

using arapuca::ssh::CommandRegistry;
using arapuca::ssh::Shell;
using arapuca::ssh::ShellContext;
using arapuca::ssh::Vfs;

struct Case {
    const char* script;
    const char* out;
    const char* err;
    int status;
};

// clang-format off
constexpr auto kCases = std::to_array<Case>({
    {R"gold(echo $((51*536+31)))gold",
     R"gold(27367
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( 2**10 )) $(( -7/2 )) $(( -7%2 )) $(( 1<<62<<1 )) $(( 9223372036854775807+1 )))gold",
     R"gold(1024 -3 -1 -9223372036854775808 -9223372036854775808
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( 0x1F + 010 + 2#101 + 36#z )))gold",
     R"gold(79
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( a=5, a*=3, a )))gold",
     R"gold(15
)gold",
     R"gold()gold",
     0},
    {R"gold(a=3; echo $(( a++ )) $a $(( ++a )) $a)gold",
     R"gold(3 4 5 5
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( 1 ? 2 : 3 )) $(( 0 && 1/0 )) $(( 1 || 1/0 )))gold",
     R"gold(2 0 1
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $((1/0)); echo after)gold",
     R"gold()gold",
     R"gold(bash: line 1: 1/0: division by 0 (error token is "0")
)gold",
     1},
    {R"gold(echo $((1 +)))gold",
     R"gold()gold",
     R"gold(bash: line 1: 1 +: syntax error: operand expected (error token is "+")
)gold",
     1},
    {R"gold(x=7; echo $((x>5)) $((x==7)) $((x!=7)) $((!x)) $((~x)))gold",
     R"gold(1 1 0 0 -8
)gold",
     R"gold()gold",
     0},
    {R"gold(set -- a "b c" d; echo $#; for i in "$@"; do echo "[$i]"; done)gold",
     R"gold(3
[a]
[b c]
[d]
)gold",
     R"gold()gold",
     0},
    {R"gold(set -- a "b c" d; for i in $@; do echo "[$i]"; done)gold",
     R"gold([a]
[b]
[c]
[d]
)gold",
     R"gold()gold",
     0},
    {R"gold(set -- a "b c" d; for i in "$*"; do echo "[$i]"; done)gold",
     R"gold([a b c d]
)gold",
     R"gold()gold",
     0},
    {R"gold(set --; for i in "$@"; do echo "[$i]"; done; echo done)gold",
     R"gold(done
)gold",
     R"gold()gold",
     0},
    {R"gold(f() { echo "fn|$1|$#|$*"; return 3; }; f z y x; echo $?)gold",
     R"gold(fn|z|3|z y x
3
)gold",
     R"gold()gold",
     0},
    {R"gold(f() { local v=1; g; }; g() { echo "v=$v"; }; v=0; f; echo "after=$v")gold",
     R"gold(v=1
after=0
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%s|%d|%x|%o|%5s|%-5s|%05d|%.2f|%e\n' a 42 255 8 r l 7 3.14159 12345.678)gold",
     R"gold(a|42|ff|10|    r|l    |00007|3.14|1.234568e+04
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%s\n' a b c)gold",
     R"gold(a
b
c
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%d %d\n' 1 2 3)gold",
     R"gold(1 2
3 0
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'no newline'; echo)gold",
     R"gold(no newline
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%b\n' 'a\tb\x41\0101')gold",
     R"gold(a	bAA
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%q\n' "a b" 'c$d' plain)gold",
     R"gold(a\ b
c\$d
plain
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%c%c\n' hello world)gold",
     R"gold(hw
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%5.2s|\n' abcdef)gold",
     R"gold(   ab|
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%d\n' abc)gold",
     R"gold(0
)gold",
     R"gold(bash: line 1: printf: abc: invalid number
)gold",
     1},
    {R"gold(printf '%+d % d %#x %#o\n' 5 5 255 8)gold",
     R"gold(+5  5 0xff 010
)gold",
     R"gold()gold",
     0},
    {R"gold(printf -v out '%03d' 7; echo $out)gold",
     R"gold(007
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%g %g %g %G\n' 0.0001 100000 1000000 1e-10)gold",
     R"gold(0.0001 100000 1e+06 1E-10
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -e 'a\tb\x41\0101\c'; echo end)gold",
     R"gold(a	bAAend
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -n x; echo y)gold",
     R"gold(xy
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -e -n 'q\n')gold",
     R"gold(q
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -- -n)gold",
     R"gold(-- -n
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $'tab\there' $'quote\'s')gold",
     R"gold(tab	here quote's
)gold",
     R"gold()gold",
     0},
    {R"gold(x="a  b   c"; echo $x; echo "$x")gold",
     R"gold(a b c
a  b   c
)gold",
     R"gold()gold",
     0},
    {R"gold(IFS=:; x="a:b::c"; for i in $x; do echo "[$i]"; done)gold",
     R"gold([a]
[b]
[]
[c]
)gold",
     R"gold()gold",
     0},
    {R"gold(IFS=, read -r a b c <<< "1,2,3,4"; echo "$a|$b|$c")gold",
     R"gold(1|2|3,4
)gold",
     R"gold()gold",
     0},
    {R"gold(read a b <<< "  one   two  three "; echo "[$a][$b]")gold",
     R"gold([one][two  three]
)gold",
     R"gold()gold",
     0},
    {R"gold(while read line; do echo "got:$line"; done <<EOF
l1
l2
EOF)gold",
     R"gold(got:l1
got:l2
)gold",
     R"gold()gold",
     0},
    {R"gold(cat <<'EOF'
$HOME `x`
EOF)gold",
     R"gold($HOME `x`
)gold",
     R"gold()gold",
     0},
    {R"gold(cat <<-EOF
	tabbed $((1+1))
	EOF)gold",
     R"gold(tabbed 2
)gold",
     R"gold()gold",
     0},
    {R"gold(x=hello; echo ${#x} ${x:1:3} ${x: -2} ${x#h*l} ${x##h*l} ${x%l*} ${x%%l*} ${x/l/L} ${x//l/L} ${x^^} ${x^})gold",
     R"gold(5 ell lo lo o hel he heLlo heLLo HELLO Hello
)gold",
     R"gold()gold",
     0},
    {R"gold(unset y; echo ${y:-def} ${y-def2} ${y:+alt} [${y}]; y=; echo ${y:-def} [${y-def2}] [${y:+alt}])gold",
     R"gold(def def2 []
def [] []
)gold",
     R"gold()gold",
     0},
    {R"gold(unset z; echo ${z:=set}; echo $z)gold",
     R"gold(set
set
)gold",
     R"gold()gold",
     0},
    // A script exits 1 on an unbound variable; bash -c exits 127, which
    // this shell does not model: it runs script text, not -c.
    {R"gold(echo ${undefinedvar:?custom message}; echo after)gold",
     R"gold()gold",
     R"gold(bash: line 1: undefinedvar: custom message
)gold",
     1},
    {R"gold(x=abc; echo ${x/#a/A} ${x/%c/C})gold",
     R"gold(Abc abC
)gold",
     R"gold()gold",
     0},
    {R"gold(case foo.tar.gz in *.zip) echo zip;; *.tar.*) echo tar;; *) echo other;; esac)gold",
     R"gold(tar
)gold",
     R"gold()gold",
     0},
    {R"gold(case X in [a-z]) echo lower;; [A-Z]) echo upper;; esac)gold",
     R"gold(upper
)gold",
     R"gold()gold",
     0},
    {R"gold(case "a b" in "a b") echo quoted;; esac)gold",
     R"gold(quoted
)gold",
     R"gold()gold",
     0},
    {R"gold(for i in 1 2 3 4 5; do [ $i -eq 2 ] && continue; [ $i -eq 4 ] && break; echo $i; done)gold",
     R"gold(1
3
)gold",
     R"gold()gold",
     0},
    {R"gold(i=0; while [ $i -lt 3 ]; do i=$((i+1)); echo w$i; done)gold",
     R"gold(w1
w2
w3
)gold",
     R"gold()gold",
     0},
    {R"gold(i=0; until [ $i -ge 2 ]; do i=$((i+1)); echo u$i; done)gold",
     R"gold(u1
u2
)gold",
     R"gold()gold",
     0},
    {R"gold(for ((i=0; i<3; i++)); do echo c$i; done)gold",
     R"gold(c0
c1
c2
)gold",
     R"gold()gold",
     0},
    {R"gold(((x=5+5)); echo $x; (( 0 )); echo $?)gold",
     R"gold(10
1
)gold",
     R"gold()gold",
     0},
    {R"gold(let a=2*3 b=a+1; echo $a $b)gold",
     R"gold(6 7
)gold",
     R"gold()gold",
     0},
    {R"gold([ -z "" ] && echo empty; [ -n "x" ] && echo nonempty)gold",
     R"gold(empty
nonempty
)gold",
     R"gold()gold",
     0},
    {R"gold([ 2 -gt 10 ]; echo $?; [ "2" \> "10" ]; echo $?)gold",
     R"gold(1
0
)gold",
     R"gold()gold",
     0},
    {R"gold([ abc = abc ] && [ abc != abd ] && echo str)gold",
     R"gold(str
)gold",
     R"gold()gold",
     0},
    {R"gold([ 1 -eq a ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(bash: line 1: [: a: integer expression expected
)gold",
     0},
    {R"gold([ ! -e /nonexistent ] && echo absent)gold",
     R"gold(absent
)gold",
     R"gold()gold",
     0},
    {R"gold([ -d / ] && [ -f / ]; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold([ 1 -lt 2 -a 3 -gt 2 ]; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold([ \( 1 -eq 1 \) -o 1 -eq 2 ]; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold([ 1 -eq 1 ; echo $?)gold",
     R"gold(2
)gold",
     R"gold(bash: line 1: [: missing `]'
)gold",
     0},
    {R"gold(test; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold([[ abc == a* ]] && echo glob; [[ abc == "a*" ]]; echo $?)gold",
     R"gold(glob
1
)gold",
     R"gold()gold",
     0},
    {R"gold([[ -n x && ( 1 -lt 2 || 0 ) ]]; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold([[ 10 -gt 9 ]] && echo arith)gold",
     R"gold(arith
)gold",
     R"gold()gold",
     0},
    {R"gold(x="a b"; [[ $x == "a b" ]] && echo nosplit)gold",
     R"gold(nosplit
)gold",
     R"gold()gold",
     0},
    {R"gold(true && echo t1 || echo f1; false && echo t2 || echo f2)gold",
     R"gold(t1
f2
)gold",
     R"gold()gold",
     0},
    {R"gold(false; echo $?; true; echo $?; ! true; echo $?)gold",
     R"gold(1
0
1
)gold",
     R"gold()gold",
     0},
    {R"gold({ echo g1; echo g2; } | cat)gold",
     R"gold(g1
g2
)gold",
     R"gold()gold",
     0},
    {R"gold((x=inner; echo $x); echo "[$x]")gold",
     R"gold(inner
[]
)gold",
     R"gold()gold",
     0},
    {R"gold(x=outer; (x=inner); echo $x)gold",
     R"gold(outer
)gold",
     R"gold()gold",
     0},
    {R"gold(echo a | (read v; echo "sub:$v"); echo "[$v]")gold",
     R"gold(sub:a
[]
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(echo nested $(echo deeper)))gold",
     R"gold(nested deeper
)gold",
     R"gold()gold",
     0},
    {R"gold(echo `echo back \`echo tick\``)gold",
     R"gold(back tick
)gold",
     R"gold()gold",
     0},
    {R"gold(x=$(printf 'a\n\n\n'); echo "[$x]")gold",
     R"gold([a]
)gold",
     R"gold()gold",
     0},
    {R"gold(echo "$(false)"; echo $?)gold",
     R"gold(
0
)gold",
     R"gold()gold",
     0},
    {R"gold(v=$(exit 7); echo $?)gold",
     R"gold(7
)gold",
     R"gold()gold",
     0},
    {R"gold(echo one 2>/dev/null; echo two >&2 2>/dev/null; echo three)gold",
     R"gold(one
three
)gold",
     R"gold(two
)gold",
     0},
    {R"gold(nosuchcmd 2>/dev/null; echo $?)gold",
     R"gold(127
)gold",
     R"gold()gold",
     0},
    {R"gold(nosuchcmd)gold",
     R"gold()gold",
     R"gold(bash: line 1: nosuchcmd: command not found
)gold",
     127},
    {R"gold(echo out; echo err >&2)gold",
     R"gold(out
)gold",
     R"gold(err
)gold",
     0},
    {R"gold({ echo a; echo b >&2; } 2>&1 | cat)gold",
     R"gold(a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(eval 'x=evald; echo $x')gold",
     R"gold(evald
)gold",
     R"gold()gold",
     0},
    {R"gold(eval echo '$((2+2))')gold",
     R"gold(4
)gold",
     R"gold()gold",
     0},
    {R"gold(sh -c 'echo "in sh: $1 $#"' zero one)gold",
     R"gold(in sh: one 1
)gold",
     R"gold()gold",
     0},
    {R"gold(bash -c 'exit 4'; echo $?)gold",
     R"gold(4
)gold",
     R"gold()gold",
     0},
    {R"gold(sh -c 'echo $((3*3))')gold",
     R"gold(9
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'echo piped' | sh)gold",
     R"gold(piped
)gold",
     R"gold()gold",
     0},
    {R"gold(x=1; export x; env | grep -c '^x=1$')gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold(readonly r=1; r=2; echo $r)gold",
     R"gold()gold",
     R"gold(bash: line 1: r: readonly variable
)gold",
     1},
    {R"gold(shift 5; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold(type cd if)gold",
     R"gold(cd is a shell builtin
if is a shell keyword
)gold",
     R"gold()gold",
     0},
    {R"gold(command -v cd)gold",
     R"gold(cd
)gold",
     R"gold()gold",
     0},
    {R"gold(alias ll='ls -l'; alias ll)gold",
     R"gold(alias ll='ls -l'
)gold",
     R"gold()gold",
     0},
    {R"gold(exit 5)gold",
     R"gold()gold",
     R"gold()gold",
     5},
    {R"gold((exit 6); echo $?)gold",
     R"gold(6
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $((  )))gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo ${#})gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo "${@:-none}")gold",
     R"gold(none
)gold",
     R"gold()gold",
     0},
    {R"gold(f() { echo "$#:$1"; }; f "" "")gold",
     R"gold(2:
)gold",
     R"gold()gold",
     0},
    {R"gold(x='$y'; y=1; echo $x "$x")gold",
     R"gold($y $y
)gold",
     R"gold()gold",
     0},
    {R"gold(echo '\n' "\n" \n)gold",
     R"gold(\n \n n
)gold",
     R"gold()gold",
     0},
    {R"gold(echo a\ b "a\"b" 'a\b')gold",
     R"gold(a b a"b a\b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo a{b,c})gold",
     R"gold(ab ac
)gold",
     R"gold()gold",
     0},
    {R"gold(set -e; false; echo notreached)gold",
     R"gold()gold",
     R"gold()gold",
     1},
    {R"gold(set -u; echo $unsetvar; echo after)gold",
     R"gold()gold",
     R"gold(bash: line 1: unsetvar: unbound variable
)gold",
     1},
    {R"gold(echo $((5 > 3 ? 10 : 20)))gold",
     R"gold(10
)gold",
     R"gold()gold",
     0},
    {R"gold(x=10; x+=5; echo $x)gold",
     R"gold(105
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '%s\n' "$((16#ff))")gold",
     R"gold(255
)gold",
     R"gold()gold",
     0},
    {R"gold(i=0; while true; do i=$((i+1)); [ $i -ge 1000 ] && break; done; echo $i)gold",
     R"gold(1000
)gold",
     R"gold()gold",
     0},
    {R"gold(:; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(if; then fi)gold",
     R"gold()gold",
     R"gold(bash: -c: line 1: syntax error near unexpected token `;'
bash: -c: line 1: `if; then fi'
)gold",
     2},
    {R"gold(echo ))gold",
     R"gold()gold",
     R"gold(bash: -c: line 1: syntax error near unexpected token `)'
bash: -c: line 1: `echo )'
)gold",
     2},
    {R"gold(for i in a b; do; done)gold",
     R"gold()gold",
     R"gold(bash: -c: line 1: syntax error near unexpected token `;'
bash: -c: line 1: `for i in a b; do; done'
)gold",
     2},
    {R"gold(x=5; echo $[x+1])gold",
     R"gold(6
)gold",
     R"gold()gold",
     0},
    {R"gold(echo "a" > /tmp/arapuca_t1; cat /tmp/arapuca_t1; echo b >> /tmp/arapuca_t1; cat /tmp/arapuca_t1; rm -f /tmp/arapuca_t1)gold",
     R"gold(a
a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(cat /nonexist 2>&1 | head -1; echo $?)gold",
     R"gold(cat: /nonexist: No such file or directory
0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( 3 > 2 )) $(( "4" + 1 )))gold",
     R"gold(1 5
)gold",
     R"gold()gold",
     0},
    {R"gold(read -r x <<< 'a\b'; echo "$x"; read y <<< 'a\b'; echo "$y")gold",
     R"gold(a\b
ab
)gold",
     R"gold()gold",
     0},
    {R"gold(echo "${x:-$(echo sub)}")gold",
     R"gold(sub
)gold",
     R"gold()gold",
     0},
    {R"gold(x=a; case $x in a|b) echo ab;; esac)gold",
     R"gold(ab
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $((010)) $((08)))gold",
     R"gold()gold",
     R"gold(bash: line 1: 08: value too great for base (error token is "08")
)gold",
     1},
    {R"gold(x=abc; echo "[${x: -5}]" "[${x:5}]" "[${x: -2:1}]" "[${x:0:-1}]")gold",
     R"gold([] [] [b] [ab]
)gold",
     R"gold()gold",
     0},
    {R"gold(x=abc; echo ${x:1:-5}; echo after)gold",
     R"gold()gold",
     R"gold(bash: line 1: -5: substring expression < 0
)gold",
     1},
    {R"gold(x=$(printf '%5000s' a); echo ${#x})gold",
     R"gold(5000
)gold",
     R"gold()gold",
     0},
    {R"gold(sh -c 'echo $0 $1' name arg)gold",
     R"gold(name arg
)gold",
     R"gold()gold",
     0},
    {R"gold(bash -c 'echo $0')gold",
     R"gold(bash
)gold",
     R"gold()gold",
     0},
    {R"gold(f() { echo $FUNCNAME; }; f; echo "[$FUNCNAME]")gold",
     R"gold(f
[]
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $((08 )))gold",
     R"gold()gold",
     R"gold(bash: line 1: 08: value too great for base (error token is "08")
)gold",
     1},
    {R"gold(a=$RANDOM$RANDOM$RANDOM; b=$RANDOM$RANDOM$RANDOM; [ "$a" != "$b" ] && echo random-varies)gold",
     R"gold(random-varies
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( RANDOM >= 0 && RANDOM <= 32767 )))gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold(seq 5)gold",
     R"gold(1
2
3
4
5
)gold",
     R"gold()gold",
     0},
    {R"gold(seq 2 4; seq 10 -3 1; seq -s, 3; seq -w 8 11)gold",
     R"gold(2
3
4
10
7
4
1
1,2,3
08
09
10
11
)gold",
     R"gold()gold",
     0},
    {R"gold(seq 1 0.5 3)gold",
     R"gold(1.0
1.5
2.0
2.5
3.0
)gold",
     R"gold()gold",
     0},
    {R"gold(seq; echo $?)gold",
     R"gold(1
)gold",
     R"gold(seq: missing operand
Try 'seq --help' for more information.
)gold",
     0},
    {R"gold(seq x; echo $?)gold",
     R"gold(1
)gold",
     R"gold(seq: invalid floating point argument: 'x'
Try 'seq --help' for more information.
)gold",
     0},
    {R"gold(for i in $(seq 1 3); do echo n$i; done)gold",
     R"gold(n1
n2
n3
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a b\nc d e\n\nf\n' | wc)gold",
     R"gold(      4       6      13
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a b\nc d e\n' | wc -l; printf 'a b\nc d e\n' | wc -w; printf 'abc' | wc -c)gold",
     R"gold(2
5
3
)gold",
     R"gold()gold",
     0},
    {R"gold(echo hello > /tmp/arapuca_w1; echo a b > /tmp/arapuca_w2; wc /tmp/arapuca_w1 /tmp/arapuca_w2; wc -l /tmp/arapuca_w1; rm -f /tmp/arapuca_w1 /tmp/arapuca_w2)gold",
     R"gold( 1  1  6 /tmp/arapuca_w1
 1  2  4 /tmp/arapuca_w2
 2  3 10 total
1 /tmp/arapuca_w1
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'root:x:0:0:root:/root:/bin/bash' | cut -d: -f1,6,7)gold",
     R"gold(root:/root:/bin/bash
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'abcdefgh' | cut -c2-4; echo 'abcdefgh' | cut -c-3; echo 'abcdefgh' | cut -c6-)gold",
     R"gold(bcd
abc
fgh
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\tb\tc\nno-tab\n' | cut -f2; printf 'a,b\nnone\n' | cut -d, -f2 -s)gold",
     R"gold(b
no-tab
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo x | cut; echo $?)gold",
     R"gold(1
)gold",
     R"gold(cut: you must specify a list of bytes, characters, or fields
Try 'cut --help' for more information.
)gold",
     0},
    {R"gold(echo 'Hello World' | tr a-z A-Z; echo 'hello' | tr -d l; echo 'aaabbb   ccc' | tr -s ' a')gold",
     R"gold(HELLO WORLD
heo
abbb ccc
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'Hello 123' | tr -cd '[:digit:]'; echo; echo 'a:b:c' | tr : '\n')gold",
     R"gold(123
a
b
c
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'b\na\nc\na\n' | sort; printf 'b\na\nc\na\n' | sort -u; printf 'b\na\nc\n' | sort -r)gold",
     R"gold(a
a
b
c
a
b
c
c
b
a
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '10\n9\n100\n' | sort -n; printf '10\n9\n100\n' | sort)gold",
     R"gold(9
10
100
10
100
9
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'x 3\ny 1\nz 2\n' | sort -k2 -n; printf 'a:3\nb:1\n' | sort -t: -k2)gold",
     R"gold(y 1
z 2
x 3
b:1
a:3
)gold",
     R"gold()gold",
     0},
    // M73: sort -k takes .char positions and the b and d modifiers. A key
    // with its own letters uses only those: -k2b -n sorts as text.
    {R"gold(printf 'a  x\nb y\nc   z\n' | sort -k2b; printf 'a  x\nb y\nc   z\n' | sort -k2)gold",
     R"gold(a  x
b y
c   z
c   z
a  x
b y
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a!z\nab\n' | sort -k1d; printf 'aa xb\naa ax\n' | sort -k2.2,2.2; printf 'ab\nba\n' | sort -k1.2,1.2)gold",
     R"gold(ab
a!z
aa ax
aa xb
ba
ab
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'x  10\ny 9\n' | sort -k2b -n; printf 'x  10\ny 9\n' | sort -k2 -n; printf '  b\n a\n' | sort -b)gold",
     R"gold(x  10
y 9
y 9
x  10
 a
  b
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\na\nb\nc\nc\nc\n' | uniq; printf 'a\na\nb\n' | uniq -c; printf 'a\na\nb\n' | uniq -d; printf 'a\na\nb\n' | uniq -u)gold",
     R"gold(a
b
c
      2 a
      1 b
a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo hello | rev)gold",
     R"gold(olleh
)gold",
     R"gold()gold",
     0},
    {R"gold(echo data | tee /tmp/arapuca_t2 >/dev/null; cat /tmp/arapuca_t2; rm -f /tmp/arapuca_t2)gold",
     R"gold(data
)gold",
     R"gold()gold",
     0},
    {R"gold(basename /usr/local/bin/tool; basename /a/b/file.tar.gz .gz; dirname /usr/local/bin/tool; dirname file; dirname /)gold",
     R"gold(tool
file.tar
/usr/local/bin
.
/
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -n hello | base64; echo aGVsbG8= | base64 -d; echo)gold",
     R"gold(aGVsbG8=
hello
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'not base64!!' | base64 -d >/dev/null; echo " status=$?")gold",
     R"gold( status=1
)gold",
     R"gold(base64: invalid input
)gold",
     0},
    {R"gold(printf 'line1\nline2\n' | base64 -w0; echo)gold",
     R"gold(bGluZTEKbGluZTIK
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'abc' | md5sum; printf 'abc' | sha256sum)gold",
     R"gold(900150983cd24fb0d6963f7d28e17f72  -
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -
)gold",
     R"gold()gold",
     0},
    {R"gold(expr 1 + 2; expr 7 / 2; expr 7 % 3; expr 2 \* 3)gold",
     R"gold(3
3
1
6
)gold",
     R"gold()gold",
     0},
    {R"gold(expr length hello; expr substr hello 2 3; expr index hello l)gold",
     R"gold(5
ell
3
)gold",
     R"gold()gold",
     0},
    {R"gold(expr 5 \> 3; expr 3 = 3; expr abc : 'a\(.\)c'; expr abc : 'a.c')gold",
     R"gold(1
1
b
3
)gold",
     R"gold()gold",
     0},
    {R"gold(expr 0; echo $?; expr 1 / 0; echo $?; expr a + 1; echo $?)gold",
     R"gold(0
1
2
2
)gold",
     R"gold(expr: division by zero
expr: non-integer argument
)gold",
     0},
    {R"gold(echo 'hello world' | sed 's/world/there/')gold",
     R"gold(hello there
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'aaa' | sed 's/a/b/g'; echo 'aaa' | sed 's/a/b/2')gold",
     R"gold(bbb
aba
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'one\ntwo\nthree\n' | sed -n '2p'; printf 'one\ntwo\nthree\n' | sed '2d'; printf 'one\ntwo\nthree\n' | sed -n '$p')gold",
     R"gold(two
one
three
three
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'one\ntwo\nthree\n' | sed '/two/d'; printf 'one\ntwo\nthree\n' | sed -n '/o/p')gold",
     R"gold(one
three
one
two
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'key=value' | sed 's/\(.*\)=\(.*\)/\2=\1/'; echo 'key=value' | sed -E 's/(.*)=(.*)/[\2]/')gold",
     R"gold(value=key
[value]
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'a.b.c' | sed 's/\./-/g'; echo '  spaced  ' | sed 's/^ *//;s/ *$//')gold",
     R"gold(a-b-c
spaced
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\nb\nc\n' | sed '1,2s/^/> /'; printf 'a\nb\nc\n' | sed '2q')gold",
     R"gold(> a
> b
c
a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo abc | sed 'y/abc/xyz/'; printf 'a\nb\n' | sed '='; printf 'a\nb\n' | sed '1i\
header')gold",
     R"gold(xyz
1
a
2
b
header
a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo x > /tmp/arapuca_s1; sed -i 's/x/y/' /tmp/arapuca_s1; cat /tmp/arapuca_s1; rm -f /tmp/arapuca_s1)gold",
     R"gold(y
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'test' | sed 's/t/T/; s/e/E/'; echo hello | sed 's/l*/X/g')gold",
     R"gold(TEst
XhXeXoX
)gold",
     R"gold()gold",
     0},
    {R"gold(echo abc | sed 'k'; echo $?)gold",
     R"gold(1
)gold",
     R"gold(sed: -e expression #1, char 1: unknown command: `k'
)gold",
     0},
    {R"gold(echo 'a b c' | awk '{print $2}'; echo 'a b c' | awk '{print $NF}'; echo 'a b c' | awk '{print NF}')gold",
     R"gold(b
c
3
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'root:x:0:0' | awk -F: '{print $1, $3}')gold",
     R"gold(root 0
)gold",
     R"gold()gold",
     0},
    {R"gold(printf '1\n2\n3\n' | awk '{s+=$1} END {print s}')gold",
     R"gold(6
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a 1\nb 2\nc 3\n' | awk 'NR==2'; printf 'a 1\nb 2\n' | awk '$2 > 1 {print $1}')gold",
     R"gold(b 2
b
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'MemTotal: 100 kB\nMemFree: 40 kB\n' | awk '/MemTotal/{print $2}')gold",
     R"gold(100
)gold",
     R"gold()gold",
     0},
    {R"gold(echo | awk '{print 1/3, 10/2, 2^10}')gold",
     R"gold(0.333333 5 1024
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'hello' | awk '{print length($0), toupper($0), substr($0, 2, 3), index($0, "l")}')gold",
     R"gold(5 HELLO ell 3
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\nb\na\n' | awk '!seen[$0]++')gold",
     R"gold(a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'x' | awk 'BEGIN {print "start"} {print} END {print "end", NR}')gold",
     R"gold(start
x
end 1
)gold",
     R"gold()gold",
     0},
    {R"gold(echo '1 2 3' | awk '{for (i = 1; i <= NF; i++) sum += $i; print sum}')gold",
     R"gold(6
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'a,b;c' | awk '{n = split($0, parts, /[,;]/); print n, parts[1], parts[3]}')gold",
     R"gold(3 a c
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'foo bar foo' | awk '{gsub(/foo/, "baz"); print}')gold",
     R"gold(baz bar baz
)gold",
     R"gold()gold",
     0},
    {R"gold(echo '3.5' | awk '{printf "%d %.2f %s\n", $1, $1, "x"}')gold",
     R"gold(3 3.50 x
)gold",
     R"gold()gold",
     0},
    {R"gold(awk 'BEGIN { x["a"]=1; x["b"]=2; n=0; for (k in x) n++; print n }')gold",
     R"gold(2
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'a b' | awk '{$2 = "z"; print; print NF}')gold",
     R"gold(a z
2
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 5 | awk '{ if ($1 > 3) print "big"; else print "small" }')gold",
     R"gold(big
)gold",
     R"gold()gold",
     0},
    {R"gold(awk 'BEGIN { print substr("hello", 0, 2), substr("hello", -1) }')gold",
     R"gold(he hello
)gold",
     R"gold()gold",
     0},
    {R"gold(awk '{print $1' </dev/null; echo $?)gold",
     R"gold(2
)gold",
     R"gold(awk: line 2: missing } near end of file
)gold",
     0},
    {R"gold(echo a b c | xargs echo; echo 'a b c' | xargs -n1 echo)gold",
     R"gold(a b c
a
b
c
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'x\ny\n' | xargs -I{} echo item-{})gold",
     R"gold(item-x
item-y
)gold",
     R"gold()gold",
     0},
    {R"gold(echo | xargs; echo $?; printf '' | xargs -r echo none; echo $?)gold",
     R"gold(
0
0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'one two' | xargs -n 1 printf '<%s>\n')gold",
     R"gold(<one>
<two>
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\0b\0' | xargs -0 echo)gold",
     R"gold(a b
)gold",
     R"gold()gold",
     0},
    {R"gold(cat /etc/passwd 2>/dev/null | head -1 | cut -d: -f1 > /dev/null; echo ok)gold",
     R"gold(ok
)gold",
     R"gold()gold",
     0},
    {R"gold(yes | head -3; yes no | head -2)gold",
     R"gold(y
y
y
no
no
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'abcdef' | dd bs=2 count=2 2>/dev/null; echo)gold",
     R"gold(abcd
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'abcdef' | dd bs=4 count=1 2>&1 >/dev/null | head -2)gold",
     R"gold(1+0 records in
1+0 records out
)gold",
     R"gold()gold",
     0},
    {R"gold(grep -c root <<< $'root\nuser\nroot'; grep -n user <<< $'root\nuser')gold",
     R"gold(2
2:user
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'foo123\nbar\n' | grep '[0-9]\+'; printf 'foo123\nbar\n' | grep -E '[0-9]+$')gold",
     R"gold(foo123
foo123
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'ab\nAB\n' | grep -i ab; printf 'cat\ncatalog\n' | grep -w cat; printf 'x\nxy\n' | grep -x x)gold",
     R"gold(ab
AB
cat
x
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'ab12cd34\n' | grep -o '[0-9]*' ; printf 'ab12cd34\n' | grep -oE '[0-9]+')gold",
     R"gold(12
34
12
34
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a|b\nab\n' | grep -F 'a|b'; printf 'one\ntwo\n' | grep -v one)gold",
     R"gold(a|b
two
)gold",
     R"gold()gold",
     0},
    {R"gold(echo x | grep '\('; echo $?)gold",
     R"gold(2
)gold",
     R"gold(grep: Unmatched ( or \(
)gold",
     0},
    {R"gold(echo 'model name : Xeon' | grep 'model name' | awk -F: '{print $2}' | tr -d ' ')gold",
     R"gold(Xeon
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\nb\nc\n' | tail -n +2; printf 'a\nb\nc\n' | head -c 3; echo)gold",
     R"gold(b
c
a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'aA_b!' | grep -o -i '\W'; echo a | grep -ci '[^a]'; echo foobar | grep -c '\bbar'; echo 'foo bar' | grep -o '\<bar\>')gold",
     R"gold(!
0
0
bar
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\nb\n' | sed 'N;P;D'; printf 'x\nfoo\nfoo\n' | sed '0,/foo/s//bar/'; printf 'a\tb\n' | sed -n l)gold",
     R"gold(a
b
x
bar
foo
a\tb$
)gold",
     R"gold()gold",
     0},
    {R"gold(awk 'BEGIN { printf "%.2f|%c|%c|%d\n", 12345.678, 65, "hello", "3.9" }')gold",
     R"gold(12345.68|A|h|3
)gold",
     R"gold()gold",
     0},
    {R"gold(awk 'BEGIN { a["x"]; a["y"]; print length(a); x = 5; print (x > 3) ? "big" : "small" }')gold",
     R"gold(2
big
)gold",
     R"gold()gold",
     0},
    {R"gold(awk 'BEGIN { print 1e15, 1e16, 1e19, 1e20, 2^53 + 1 }')gold",
     R"gold(1000000000000000 10000000000000000 10000000000000000000 1e+20 9007199254740992
)gold",
     R"gold()gold",
     0},
    {R"gold(echo aGk | base64 -d; echo " rc=$?"; echo aGk= | base64 -d; echo " rc=$?")gold",
     R"gold(hi rc=1
hi rc=0
)gold",
     R"gold(base64: invalid input
)gold",
     0},
    {R"gold(printf 'l1\nl2\n' > /tmp/arapuca_g1; awk 'BEGIN { while ((getline line < "/tmp/arapuca_g1") > 0) n++; print n, line }'; rm -f /tmp/arapuca_g1)gold",
     R"gold(2 l2
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'a b' | awk '{ print $2 > "/tmp/arapuca_p1"; print "x" >> "/tmp/arapuca_p1" }'; cat /tmp/arapuca_p1; rm -f /tmp/arapuca_p1)gold",
     R"gold(b
x
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'one\ntwo\n' | cut -f1,1,1,2-,1 -d' '; echo abcdef | cut -c1,3,2-4)gold",
     R"gold(one
two
abcd
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'Hello World 42' | tr '[:upper:][:digit:]' 'X'; echo 'abc' | tr -d '[:alpha:]'; echo)gold",
     R"gold(Xello Xorld XX


)gold",
     R"gold()gold",
     0},
    {R"gold(ls ''; echo rc=$?)gold",
     R"gold(rc=2
)gold",
     R"gold(ls: cannot access '': No such file or directory
)gold",
     0},
    {R"gold(cat '' 'a b'; echo rc=$?)gold",
     R"gold(rc=1
)gold",
     R"gold(cat: '': No such file or directory
cat: 'a b': No such file or directory
)gold",
     0},
    {R"gold(rm ''; mkdir ''; touch ''; echo rc=$?)gold",
     R"gold(rc=1
)gold",
     R"gold(rm: cannot remove '': No such file or directory
mkdir: cannot create directory '': No such file or directory
touch: cannot touch '': No such file or directory
)gold",
     0},
    {R"gold(cd ''; echo rc=$? ; pwd >/dev/null)gold",
     R"gold(rc=0
)gold",
     R"gold()gold",
     0},
    {R"gold(head ''; echo rc=$?)gold",
     R"gold(rc=1
)gold",
     R"gold(head: cannot open '' for reading: No such file or directory
)gold",
     0},
    {R"gold(cat /etc/hostname/; cat /etc/hostname/x; ls /etc/hostname/; echo rc=$?)gold",
     R"gold(rc=2
)gold",
     R"gold(cat: /etc/hostname/: Not a directory
cat: /etc/hostname/x: Not a directory
ls: cannot access '/etc/hostname/': Not a directory
)gold",
     0},
    {R"gold(ln -s /etc/hostname lk; cat lk/; ls lk/; cat lk >/dev/null; echo rc=$?; rm lk)gold",
     R"gold(rc=0
)gold",
     R"gold(cat: lk/: Not a directory
ls: cannot access 'lk/': Not a directory
)gold",
     0},
    {R"gold(echo hi > a; cp a b; cat b; cp a a; cp a .; echo rc=$?)gold",
     R"gold(hi
rc=1
)gold",
     R"gold(cp: 'a' and 'a' are the same file
cp: 'a' and './a' are the same file
)gold",
     0},
    {R"gold(mkdir d; cp d e; echo rc=$?; cp; cp a; cp nofile b; echo rc=$?)gold",
     R"gold(rc=1
rc=1
)gold",
     R"gold(cp: -r not specified; omitting directory 'd'
cp: missing file operand
Try 'cp --help' for more information.
cp: missing destination file operand after 'a'
Try 'cp --help' for more information.
cp: cannot stat 'nofile': No such file or directory
)gold",
     0},
    {R"gold(echo hi > a; mkdir d; cp a d; cp -v a d/; ls d; cp -r d e; ls e)gold",
     R"gold('a' -> 'd/a'
a
a
)gold",
     R"gold()gold",
     0},
    {R"gold(mkdir -p d/x; cp -r d d/x/y; echo rc=$?)gold",
     R"gold(rc=1
)gold",
     R"gold(cp: cannot copy a directory, 'd', into itself, 'd/x/y'
)gold",
     0},
    {R"gold(mv nofile x; echo hi > a; mv a a; mv a b; cat b; ls a; echo rc=$?)gold",
     R"gold(hi
rc=2
)gold",
     R"gold(mv: cannot stat 'nofile': No such file or directory
mv: 'a' and 'a' are the same file
ls: cannot access 'a': No such file or directory
)gold",
     0},
    {R"gold(mkdir -p d/x; mv d d/x; echo rc=$?)gold",
     R"gold(rc=1
)gold",
     R"gold(mv: cannot move 'd' to a subdirectory of itself, 'd/x/d'
)gold",
     0},
    {R"gold(echo a > f; mkdir g; mv g f; mv f g; ls g; echo rc=$?)gold",
     R"gold(f
rc=0
)gold",
     R"gold(mv: cannot overwrite non-directory 'f' with directory 'g'
)gold",
     0},
    {R"gold(mkdir -p s/t; echo x > s/t/f; mv -v s u; cat u/t/f; ls s; echo rc=$?)gold",
     R"gold(renamed 's' -> 'u'
x
rc=2
)gold",
     R"gold(ls: cannot access 's': No such file or directory
)gold",
     0},
    {R"gold(tar; echo rc=$?; tar xf nofile; echo rc=$?)gold",
     R"gold(rc=2
rc=2
)gold",
     R"gold(tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options
Try 'tar --help' or 'tar --usage' for more information.
tar: nofile: Cannot open: No such file or directory
tar: Error is not recoverable: exiting now
)gold",
     0},
    {R"gold(tar xzf nofile; echo rc=$?)gold",
     R"gold(rc=2
)gold",
     R"gold(tar (child): nofile: Cannot open: No such file or directory
tar (child): Error is not recoverable: exiting now
tar: Child returned status 2
tar: Error is not recoverable: exiting now
)gold",
     0},
    {R"gold(: > e; tar xf e; echo rc=$?; echo hi > t; tar xzf t; echo rc=$?; tar xf t; echo rc=$?)gold",
     R"gold(rc=2
rc=2
rc=2
)gold",
     R"gold(tar: This does not look like a tar archive
tar: Exiting with failure status due to previous errors

gzip: stdin: not in gzip format
tar: Child returned status 1
tar: Error is not recoverable: exiting now
tar: This does not look like a tar archive
tar: Exiting with failure status due to previous errors
)gold",
     0},
    {R"gold(tar cf o.tar; echo rc=$?; tar cf o.tar nofile; echo rc=$?; tar cf o.tar /etc/hostname; echo rc=$?; ls -l o.tar | cut -d' ' -f5)gold",
     R"gold(rc=2
rc=2
rc=0
10240
)gold",
     R"gold(tar: Cowardly refusing to create an empty archive
Try 'tar --help' or 'tar --usage' for more information.
tar: nofile: Cannot stat: No such file or directory
tar: Exiting with failure status due to previous errors
tar: Removing leading `/' from member names
)gold",
     0},
    {R"gold(mkdir d; echo x > f; mkdir -p f/b d/e/g; ls d/e; echo rc=$?)gold",
     R"gold(g
rc=0
)gold",
     R"gold(mkdir: cannot create directory 'f': Not a directory
)gold",
     0},
    {R"gold(mkdir d e; touch d/x e/y f g; ls g f d e nofile; echo rc=$?)gold",
     R"gold(f
g

d:
x

e:
y
rc=2
)gold",
     R"gold(ls: cannot access 'nofile': No such file or directory
)gold",
     0},
    {R"gold(mkdir d; touch f; ls d; ls f d; ls -l f g 2>&1 | wc -l)gold",
     R"gold(f

d:
2
)gold",
     R"gold()gold",
     0},
    {R"gold(sed p 'a b'; echo rc=$?; sort 'a b'; echo rc=$?; wc 'a b' nofile; rev 'a b'; echo rc=$?)gold",
     R"gold(rc=2
rc=2
0 0 0 total
rc=1
)gold",
     R"gold(sed: can't read a b: No such file or directory
sort: cannot read: 'a b': No such file or directory
wc: 'a b': No such file or directory
wc: nofile: No such file or directory
rev: cannot open a b: No such file or directory
)gold",
     0},
    {R"gold(awk 1 'a b'; echo rc=$?; uniq 'a b'; cut -f1 'a b'; echo rc=$?)gold",
     R"gold(rc=2
rc=1
)gold",
     R"gold(awk: cannot open "a b" (No such file or directory)
uniq: 'a b': No such file or directory
cut: 'a b': No such file or directory
)gold",
     0},
    {R"gold(: > f; mkdir -p f; mkdir -p f/x; echo rc=$?)gold",
     R"gold(rc=1
)gold",
     R"gold(mkdir: cannot create directory 'f': File exists
mkdir: cannot create directory 'f': Not a directory
)gold",
     0},
    {R"gold(ls zz aa; echo rc=$?)gold",
     R"gold(rc=2
)gold",
     R"gold(ls: cannot access 'zz': No such file or directory
ls: cannot access 'aa': No such file or directory
)gold",
     0},
    // trap, jobs, fg, bg, wait and getopts, with no job running.
    {R"gold(jobs -l; jobs -p; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(trap 'echo a' INT; trap 'echo b' TERM; trap -p INT; trap - INT TERM)gold",
     R"gold(trap -- 'echo a' SIGINT
)gold",
     R"gold()gold",
     0},
    {R"gold(trap -- x -1; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: trap: -1: invalid signal specification
)gold",
     0},
    {R"gold(wait -n; echo $?)gold",
     R"gold(127
)gold",
     R"gold()gold",
     0},
    {R"gold(set -- a b c; OPTIND=9; getopts a v; echo $? $v $OPTIND)gold",
     R"gold(1 ? 4
)gold",
     R"gold()gold",
     0},
    {R"gold(OPTERR=0; getopts a v -z; echo $? $v)gold",
     R"gold(0 ?
)gold",
     R"gold()gold",
     0},
    {R"gold(trap 'echo bye' EXIT; echo hi)gold",
     R"gold(hi
bye
)gold",
     R"gold()gold",
     0},
    {R"gold(trap 'echo bye; exit 3' EXIT; echo hi)gold",
     R"gold(hi
bye
)gold",
     R"gold()gold",
     3},
    {R"gold((trap 'echo sub' EXIT; echo in); echo out)gold",
     R"gold(in
sub
out
)gold",
     R"gold()gold",
     0},
    {R"gold(trap -l | head -n1)gold",
     R"gold( 1) SIGHUP	 2) SIGINT	 3) SIGQUIT	 4) SIGILL	 5) SIGTRAP
)gold",
     R"gold()gold",
     0},
    {R"gold(fg; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: fg: no job control
)gold",
     0},
    {R"gold(fg %1; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: fg: no job control
)gold",
     0},
    {R"gold(bg; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: bg: no job control
)gold",
     0},
    {R"gold(jobs; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(jobs %1; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: jobs: %1: no such job
)gold",
     0},
    {R"gold(wait; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(wait 123; echo $?)gold",
     R"gold(127
)gold",
     R"gold(bash: line 1: wait: pid 123 is not a child of this shell
)gold",
     0},
    {R"gold(wait %1; echo $?)gold",
     R"gold(127
)gold",
     R"gold(bash: line 1: wait: %1: no such job
)gold",
     0},
    {R"gold(wait x; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: wait: `x': not a pid or valid job spec
)gold",
     0},
    {R"gold(trap "echo hi" INT TERM; trap; trap - INT TERM)gold",
     R"gold(trap -- 'echo hi' SIGINT
trap -- 'echo hi' SIGTERM
)gold",
     R"gold()gold",
     0},
    {R"gold(trap '' 1; trap "it's" 2; trap; trap - 1 2)gold",
     R"gold(trap -- '' SIGHUP
trap -- 'it'\''s' SIGINT
)gold",
     R"gold()gold",
     0},
    {R"gold(trap x FOO; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: trap: FOO: invalid signal specification
)gold",
     0},
    {R"gold(trap INT; trap; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(getopts; echo $?)gold",
     R"gold(2
)gold",
     R"gold(getopts: usage: getopts optstring name [arg ...]
)gold",
     0},
    {R"gold(set -- -a -b x -c; while getopts ab: o; do echo "$o ${OPTARG-unset} $OPTIND"; done; echo "end $o $OPTIND")gold",
     R"gold(a unset 2
b x 4
? unset 5
end ? 5
)gold",
     R"gold(bash: illegal option -- c
)gold",
     0},
    {R"gold(set -- -b; getopts ab: o; echo "$? $o ${OPTARG-unset}")gold",
     R"gold(0 ? unset
)gold",
     R"gold(bash: option requires an argument -- b
)gold",
     0},
    {R"gold(set -- -ax; getopts :b o; echo "$? $o ${OPTARG-unset}")gold",
     R"gold(0 ? a
)gold",
     R"gold()gold",
     0},
    {R"gold(getopts a o -a; echo "$? $o $OPTIND")gold",
     R"gold(0 a 2
)gold",
     R"gold()gold",
     0},
    {R"gold(set -- -abfoo -- z; while getopts ab: o; do echo "$o ${OPTARG-u} $OPTIND"; done; echo "end $OPTIND")gold",
     R"gold(a u 1
b foo 2
end 3
)gold",
     R"gold()gold",
     0},
});
// clang-format on

class BashParity : public ::testing::TestWithParam<Case> {};

TEST_P(BashParity, MatchesRealBash) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    Shell shell(kRegistry, context);

    const Case& row = GetParam();
    const auto result = shell.execute(row.script);
    EXPECT_EQ(row.out, result.output) << row.script;
    EXPECT_EQ(row.err, result.error) << row.script;
    EXPECT_EQ(row.status, result.status) << row.script;
}

INSTANTIATE_TEST_SUITE_P(Scripts, BashParity, ::testing::ValuesIn(kCases));

}  // namespace
