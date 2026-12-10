// Parity with real dash, case by case.
//
// Ubuntu's /bin/sh is dash, and a bot that runs `sh -c` gets dash's answers,
// not bash's. Each row is a script with the stdout, stderr and exit status
// that `/bin/sh -c` gave for it on Ubuntu (dash 0.5.12; the persona ships
// 0.5.11, and none of these cases differ between the two). The fake shell
// runs the same script through `sh -c` and must give the same three things.
//
// To add a case, run it through `env -i PATH=/usr/bin:/bin HOME=/root
// /bin/sh -c` in an empty directory and copy the three results here.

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
    {R"gold(nosuchcmd; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: nosuchcmd: not found
)gold",
     0},
    {R"gold([ a == a ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: a: unexpected operator
)gold",
     0},
    {R"gold([[ a = a ]]; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: [[: not found
)gold",
     0},
    {R"gold(echo -e 'a\tb')gold",
     R"gold(-e a	b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo 'a\nb')gold",
     R"gold(a
b
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -n x; echo y)gold",
     R"gold(xy
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $RANDOM.$BASH_VERSION.)gold",
     R"gold(..
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $0)gold",
     R"gold(sh
)gold",
     R"gold()gold",
     0},
    {R"gold(echo {a,b})gold",
     R"gold({a,b}
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $'x\ty')gold",
     R"gold($x	y
)gold",
     R"gold()gold",
     0},
    {R"gold(x=hello; echo ${x:0:2})gold",
     R"gold()gold",
     R"gold(sh: 1: Bad substitution
)gold",
     2},
    {R"gold(a=(1 2 3); echo ${a[1]})gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "(" unexpected
)gold",
     2},
    {R"gold(function f { echo hi; }; f)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "}" unexpected
)gold",
     2},
    {R"gold(f() { echo hi; }; f)gold",
     R"gold(hi
)gold",
     R"gold()gold",
     0},
    {R"gold(cat <<< hi)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: redirection unexpected
)gold",
     2},
    {R"gold(source /dev/null; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: source: not found
)gold",
     0},
    {R"gold(declare -i x=1; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: declare: not found
)gold",
     0},
    {R"gold(let x=1+1; echo $x)gold",
     R"gold(
)gold",
     R"gold(sh: 1: let: not found
)gold",
     0},
    {R"gold(read -p 'x' v < /dev/null; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold(cd /nonexistent; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: cd: can't cd to /nonexistent
)gold",
     0},
    {R"gold(if true; then echo x)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "fi")
)gold",
     2},
    {R"gold(for i in 1 2; do echo $i)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "done")
)gold",
     2},
    {R"gold(echo $((51*536+31)))gold",
     R"gold(27367
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( 1 / 0 )))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: division by zero: " 1 / 0 "
)gold",
     2},
    {R"gold(set -o pipefail; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: set: Illegal option -o pipefail
)gold",
     2},
    {R"gold(((x=1)); echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(case x in x) echo y;; esac)gold",
     R"gold(y
)gold",
     R"gold()gold",
     0},
    {R"gold(echo "$((2**3))")gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting primary: "2**3"
)gold",
     2},
    {R"gold(type ls)gold",
     R"gold(ls is /usr/bin/ls
)gold",
     R"gold()gold",
     0},
    {R"gold(command -v ls)gold",
     R"gold(/usr/bin/ls
)gold",
     R"gold()gold",
     0},
    {R"gold(echo ${#x})gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(x=abc; echo ${x#a} ${x%c})gold",
     R"gold(bc ab
)gold",
     R"gold()gold",
     0},
    {R"gold(shopt -s extglob; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: shopt: not found
)gold",
     0},
    {R"gold(echo "unterminated)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: Unterminated quoted string
)gold",
     2},
    {R"gold(local x=1)gold",
     R"gold()gold",
     R"gold(sh: 1: local: not in a function
)gold",
     2},
    {R"gold(exit 3)gold",
     R"gold()gold",
     R"gold()gold",
     3},
    {R"gold())gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: ")" unexpected
)gold",
     2},
    {R"gold(echo `echo hi`)gold",
     R"gold(hi
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(echo hi)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting ")")
)gold",
     2},
    {R"gold([ 1 -eq a ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: Illegal number: a
)gold",
     0},
    {R"gold(test -z; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $PPID | grep -c .)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold(echo ${x:-def} ${y:=set} $y)gold",
     R"gold(def set set
)gold",
     R"gold()gold",
     0},
    {R"gold(echo ${undefined?not set})gold",
     R"gold()gold",
     R"gold(sh: 1: undefined: not set
)gold",
     2},
    {R"gold(alias ll='ls -l'; alias ll)gold",
     R"gold(ll='ls -l'
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $SHELLOPTS.$BASHOPTS.)gold",
     R"gold(..
)gold",
     R"gold()gold",
     0},
    {R"gold(echo hi >& /dev/null; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: Bad fd number
)gold",
     2},
    {R"gold(f() ( echo sub ); f)gold",
     R"gold(sub
)gold",
     R"gold()gold",
     0},
    {R"gold(select x in a; do break; done)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "do" unexpected
)gold",
     2},
    {R"gold(echo ~root)gold",
     R"gold(/root
)gold",
     R"gold()gold",
     0},
    {R"gold(x=1 y=2; echo $x$y)gold",
     R"gold(12
)gold",
     R"gold()gold",
     0},
    {R"gold(until true; do :; done; echo done)gold",
     R"gold(done
)gold",
     R"gold()gold",
     0},
    {R"gold([ a = ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: =: argument expected
)gold",
     0},
    {R"gold([ a b c ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: a: unexpected operator
)gold",
     0},
    {R"gold([ 1 -eq x ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: Illegal number: x
)gold",
     0},
    {R"gold([ a; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: missing ]
)gold",
     0},
    {R"gold(test a b; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: test: a: unexpected operator
)gold",
     0},
    {R"gold([ = a ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: =: unexpected operator
)gold",
     0},
    {R"gold([ ! a = ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: =: argument expected
)gold",
     0},
    {R"gold([ \( a ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: closing paren expected
)gold",
     0},
    {R"gold(test 1 -gt; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: test: -gt: argument expected
)gold",
     0},
    {R"gold([ a -a b c ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: b: unexpected operator
)gold",
     0},
    {R"gold(test 1 -eq x; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: test: Illegal number: x
)gold",
     0},
    {R"gold(set -Z; echo x)gold",
     R"gold()gold",
     R"gold(sh: 1: set: Illegal option -Z
)gold",
     2},
    {R"gold(set -B; echo x)gold",
     R"gold()gold",
     R"gold(sh: 1: set: Illegal option -B
)gold",
     2},
    {R"gold(read -t 1 x </dev/null; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: read: Illegal option -t
)gold",
     0},
    {R"gold(read -a x </dev/null; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: read: Illegal option -a
)gold",
     0},
    {R"gold(type nosuch; echo $?)gold",
     R"gold(nosuch: not found
127
)gold",
     R"gold()gold",
     0},
    {R"gold(command -v nosuch; echo $?)gold",
     R"gold(127
)gold",
     R"gold()gold",
     0},
    {R"gold(command -v declare; echo $?)gold",
     R"gold(127
)gold",
     R"gold()gold",
     0},
    {R"gold(type declare; echo $?)gold",
     R"gold(declare: not found
127
)gold",
     R"gold()gold",
     0},
    {R"gold(f(){ local x=1; echo $x; }; f)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold(exit foo; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: exit: Illegal number: foo
)gold",
     2},
    {R"gold(export -n X; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: export: Illegal option -n
)gold",
     2},
    {R"gold(echo "a\cb"; echo z)gold",
     R"gold(az
)gold",
     R"gold()gold",
     0},
    {R"gold(shift 5; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: shift: can't shift that many
)gold",
     2},
    {R"gold(shift x; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: shift: Illegal number: x
)gold",
     2},
    {R"gold(echo -n -e x; echo)gold",
     R"gold(-e x
)gold",
     R"gold()gold",
     0},
    {R"gold(echo -en x; echo)gold",
     R"gold(-en x

)gold",
     R"gold()gold",
     0},
    {R"gold(sh -c; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 0: -c requires an argument
)gold",
     0},
    {R"gold(sh /nope; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 0: cannot open /nope: No such file
)gold",
     0},
    {R"gold(sh -c 'echo $0')gold",
     R"gold(sh
)gold",
     R"gold()gold",
     0},
    {R"gold(sh -c 'echo $0' name)gold",
     R"gold(name
)gold",
     R"gold()gold",
     0},
    {R"gold(bash -c '[[ a = a ]] && echo ok')gold",
     R"gold(ok
)gold",
     R"gold()gold",
     0},
    {R"gold(sh -c 'nosuch'; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: nosuch: not found
)gold",
     0},
    {R"gold(x=hello; echo ${x/l/L})gold",
     R"gold()gold",
     R"gold(sh: 1: Bad substitution
)gold",
     2},
    {R"gold(x=hello; echo ${!x})gold",
     R"gold()gold",
     R"gold(sh: 1: Bad substitution
)gold",
     2},
    {R"gold(x=; echo ${x:?empty})gold",
     R"gold()gold",
     R"gold(sh: 1: x: empty
)gold",
     2},
    {R"gold(echo ${#})gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $((3**2)))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting primary: "3**2"
)gold",
     2},
    {R"gold(echo $((1,2)))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting EOF: "1,2"
)gold",
     2},
    {R"gold(x=abc; echo $((x+1)))gold",
     R"gold()gold",
     R"gold(sh: 1: Illegal number: abc
)gold",
     2},
    {R"gold(x=0x10; echo $((x+1)))gold",
     R"gold(17
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( 1 +)))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting primary: " 1 +"
)gold",
     2},
    {R"gold(echo $(( (1 )))gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: Missing '))'
)gold",
     2},
    {R"gold(f() { return 3; }; f; echo $?)gold",
     R"gold(3
)gold",
     R"gold()gold",
     0},
    {R"gold(for 1 in a; do :; done)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: Bad for loop variable
)gold",
     2},
    {R"gold(echo a >&x)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: Bad fd number
)gold",
     2},
    {R"gold(echo a >&2 2>&1)gold",
     R"gold()gold",
     R"gold(a
)gold",
     0},
    {R"gold(case a in)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting ")")
)gold",
     2},
    {R"gold(if)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "then")
)gold",
     2},
    {R"gold(then)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "then" unexpected
)gold",
     2},
    {R"gold(fi)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "fi" unexpected
)gold",
     2},
    {R"gold(done)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "done" unexpected
)gold",
     2},
    {R"gold(echo ok; ()gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting ")")
)gold",
     2},
    {R"gold({ echo)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "}")
)gold",
     2},
    {R"gold(echo $((1 ? 2)))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting ':': "1 ? 2"
)gold",
     2},
    {R"gold(eval 'if'; echo $?)gold",
     R"gold()gold",
     R"gold(sh: 1: eval: Syntax error: end of file unexpected (expecting "then")
)gold",
     2},
    {R"gold(eval 'echo $((1/0))'; echo after)gold",
     R"gold()gold",
     R"gold(sh: 1: eval: arithmetic expression: division by zero: "1/0"
)gold",
     2},
    {R"gold(echo $LINENO)gold",
     R"gold(
)gold",
     R"gold()gold",
     0},
    {R"gold([ -n ]; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo hi &> /dev/null; wait; echo $?)gold",
     R"gold(hi
0
)gold",
     R"gold()gold",
     0},
    {R"gold(eval "x=; echo \${x:?e}")gold",
     R"gold()gold",
     R"gold(sh: 1: eval: x: e
)gold",
     2},
    {R"gold(eval "echo \${x:0:1}")gold",
     R"gold()gold",
     R"gold(sh: 1: eval: Bad substitution
)gold",
     2},
    {R"gold(eval "cd /x"; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: cd: can't cd to /x
)gold",
     0},
    {R"gold(eval "nosuch"; echo $?)gold",
     R"gold(127
)gold",
     R"gold(sh: 1: eval: nosuch: not found
)gold",
     0},
    {R"gold(f(){ echo ${x:0:1}; }; f)gold",
     R"gold()gold",
     R"gold(sh: 1: Bad substitution
)gold",
     2},
    {R"gold(echo $((1 ? 2 :)))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting primary: "1 ? 2 :"
)gold",
     2},
    {R"gold(echo $(( 1 ) ))gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: Missing '))'
)gold",
     2},
    {R"gold(case a in a)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting ")")
)gold",
     2},
    {R"gold(while)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "do")
)gold",
     2},
    {R"gold(for x)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "do")
)gold",
     2},
    {R"gold(for x in)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected
)gold",
     2},
    {R"gold({)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "}")
)gold",
     2},
    {R"gold(if true; then :; else)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "fi")
)gold",
     2},
    {R"gold(while :; do)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: end of file unexpected (expecting "done")
)gold",
     2},
    {R"gold(x=1; [ \( $x = 1 \) ]; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(alias a=b; alias; alias a)gold",
     R"gold(a='b'
a='b'
)gold",
     R"gold()gold",
     0},
    {R"gold(if then)gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: "then" unexpected
)gold",
     2},
    {R"gold(( ))gold",
     R"gold()gold",
     R"gold(sh: 1: Syntax error: ")" unexpected
)gold",
     2},
    {R"gold([ ! -eq ]; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold([ -f = ]; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold([ ! = ]; echo $?)gold",
     R"gold(1
)gold",
     R"gold()gold",
     0},
    {R"gold([ "(" = ]; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: [: closing paren expected
)gold",
     0},
    {R"gold(test a -eq 1 -o b -eq 1; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: test: Illegal number: a
)gold",
     0},
    {R"gold(x=1a; echo $((x)))gold",
     R"gold()gold",
     R"gold(sh: 1: Illegal number: 1a
)gold",
     2},
    {R"gold(x=08; echo $((x)))gold",
     R"gold()gold",
     R"gold(sh: 1: Illegal number: 08
)gold",
     2},
    {R"gold(x=' 5'; echo $((x)))gold",
     R"gold(5
)gold",
     R"gold()gold",
     0},
    {R"gold(x=0x1f; echo $((x+1)))gold",
     R"gold(32
)gold",
     R"gold()gold",
     0},
    {R"gold(set -E; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(set -o nolog; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $-.)gold",
     R"gold(.
)gold",
     R"gold()gold",
     0},
    {R"gold(set -u; echo $zz; echo after)gold",
     R"gold()gold",
     R"gold(sh: 1: zz: parameter not set
)gold",
     2},
    {R"gold(echo '\101' '\0101' '\x41' '\E')gold",
     R"gold(A A \x41 \E
)gold",
     R"gold()gold",
     0},
    {R"gold(echo $(( )))gold",
     R"gold()gold",
     R"gold(sh: 1: arithmetic expression: expecting primary: " "
)gold",
     2},
    {R"gold(exit -1)gold",
     R"gold()gold",
     R"gold(sh: 1: exit: Illegal number: -1
)gold",
     2},
    {R"gold(exit +1)gold",
     R"gold()gold",
     R"gold()gold",
     1},
    {R"gold(eval '/bin/sh -c nosuch')gold",
     R"gold()gold",
     R"gold(/bin/sh: 1: nosuch: not found
)gold",
     127},
    {R"gold(/bin/sh -c 'echo ${x:0:1}')gold",
     R"gold()gold",
     R"gold(/bin/sh: 1: Bad substitution
)gold",
     2},
    {R"gold(echo $((1 ? 2 : 3)))gold",
     R"gold(2
)gold",
     R"gold()gold",
     0},

    // trap, jobs, fg, bg, wait and getopts, with no job running.
    {R"gold(trap -- x -1; echo $?)gold",
     R"gold(1
)gold",
     R"gold(trap: -1: bad trap
)gold",
     0},
    {R"gold(set -- -a; OPTIND=5; getopts a v; echo $? $v $OPTIND)gold",
     R"gold(0 a 2
)gold",
     R"gold()gold",
     0},
    {R"gold(OPTERR=0; getopts a v -z; echo $? $v)gold",
     R"gold(0 ?
)gold",
     R"gold(Illegal option -z
)gold",
     0},
    {R"gold(trap 'echo bye' EXIT; echo hi)gold",
     R"gold(hi
bye
)gold",
     R"gold()gold",
     0},
    {R"gold(fg; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: fg: No current job
)gold",
     0},
    {R"gold(fg %1; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: fg: No such job: %1
)gold",
     0},
    {R"gold(bg; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: bg: No current job
)gold",
     0},
    {R"gold(jobs; echo $?)gold",
     R"gold(0
)gold",
     R"gold()gold",
     0},
    {R"gold(jobs %1; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: jobs: No such job: %1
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
     R"gold()gold",
     0},
    {R"gold(wait %1; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: wait: No such job: %1
)gold",
     0},
    {R"gold(wait x; echo $?)gold",
     R"gold(2
)gold",
     R"gold(sh: 1: wait: Illegal number: x
)gold",
     0},
    {R"gold(trap "echo hi" INT TERM; trap; trap - INT TERM)gold",
     R"gold(trap -- 'echo hi' INT
trap -- 'echo hi' TERM
)gold",
     R"gold()gold",
     0},
    {R"gold(trap '' 1; trap "it's" 2; trap; trap - 1 2)gold",
     R"gold(trap -- '' HUP
trap -- 'it'"'"'s' INT
)gold",
     R"gold()gold",
     0},
    {R"gold(trap x FOO; echo $?)gold",
     R"gold(1
)gold",
     R"gold(trap: FOO: bad trap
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
     R"gold(sh: 1: getopts: Usage: getopts optstring var [arg...]
)gold",
     0},
    {R"gold(set -- -a -b x -c; while getopts ab: o; do echo "$o ${OPTARG-unset} $OPTIND"; done; echo "end $o $OPTIND")gold",
     R"gold(a  2
b x 4
? unset 5
end ? 5
)gold",
     R"gold(Illegal option -c
)gold",
     0},
    {R"gold(set -- -b; getopts ab: o; echo "$? $o ${OPTARG-unset}")gold",
     R"gold(0 ? unset
)gold",
     R"gold(No arg for -b option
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
     R"gold(a  2
b foo 2
end 3
)gold",
     R"gold()gold",
     0},
});
// clang-format on

/// The script in single quotes, as one word for `sh -c`.
std::string quoted(std::string_view script) {
    std::string word = "'";
    for (const char c : script) {
        word += c == '\'' ? std::string("'\\''") : std::string(1, c);
    }
    return word + "'";
}

class DashParity : public ::testing::TestWithParam<Case> {};

TEST_P(DashParity, MatchesRealDash) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    Shell shell(kRegistry, context);

    const Case& row = GetParam();
    const auto result = shell.execute("sh -c " + quoted(row.script));
    EXPECT_EQ(row.out, result.output) << row.script;
    EXPECT_EQ(row.err, result.error) << row.script;
    EXPECT_EQ(row.status, result.status) << row.script;
}

/// An expansion the dash parser took but cannot close ends the sh child
/// only; the caller's line goes on.
TEST(DashParity, ExpansionErrorStaysInTheChildShell) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    Shell shell(kRegistry, context);

    const auto result = shell.execute("sh -c 'echo $((1 #))'; echo bash-after");
    EXPECT_EQ("bash-after\n", result.output);
    EXPECT_EQ(0, result.status);
}

/// The dialect is the child's only: bash's answers come back after it.
TEST(DashParity, DialectEndsWithTheChildShell) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    Shell shell(kRegistry, context);

    const auto result =
        shell.execute("sh -c 'echo ${x:0:2}'; echo $?; [[ a == a ]] && echo bash; nosuch");
    EXPECT_EQ("2\nbash\n", result.output);
    EXPECT_EQ("sh: 1: Bad substitution\nbash: line 1: nosuch: command not found\n", result.error);
    EXPECT_EQ(127, result.status);
}

// Real dash exits 2 on an unbound variable in a script, unlike bash's 1,
// verified on this machine; the child's fatal error is its own.
TEST(DashParity, NounsetFailureExitsTwo) {
    static const CommandRegistry kRegistry = CommandRegistry::standard();
    ShellContext context;
    context.vfs = Vfs::from_file(std::string(ARAPUCA_CONFIG_DIR) + "/filesystem.yaml");
    context.interactive = false;
    Shell shell(kRegistry, context);

    const auto result = shell.execute("sh -c 'set -u; echo $UNSET_VAR_XYZ'; echo $?");
    EXPECT_EQ("2\n", result.output);
    EXPECT_EQ("sh: 1: UNSET_VAR_XYZ: parameter not set\n", result.error);
}

INSTANTIATE_TEST_SUITE_P(Scripts, DashParity, ::testing::ValuesIn(kCases));

}  // namespace
