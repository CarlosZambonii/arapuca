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
    {R"gold(echo ${undefinedvar:?custom message}; echo after)gold",
     R"gold()gold",
     R"gold(bash: line 1: undefinedvar: custom message
)gold",
     127},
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
     127},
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
