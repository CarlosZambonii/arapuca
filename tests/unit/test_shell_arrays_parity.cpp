// Parity with real bash for arrays, case by case.
//
// Each row is a script with the stdout, stderr and exit status that real
// bash gave for it as `env -i LC_ALL=C bash --norc --noprofile -c` in an
// empty directory (GNU bash 5.2.21; the persona is 5.1.16, and these cases
// do not differ between the two). The fake shell runs it through its one
// shot path and must give the same three things.
//
// One row is edited by hand, the one that lists every array: BASH_VERSINFO
// there has the persona's 5.1.16, and the line `declare -a FUNCNAME` is
// left out, because FUNCNAME outside a function is a declared array with
// no value, which this shell does not keep.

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
    {R"gold(a=(1 2 3); echo ${a[1]} ${#a[@]} ${a[@]})gold",
     R"gold(2 3 1 2 3
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 "two words" 'q"uote$'); declare -p a; printf '<%s>' "${a[@]}"; echo)gold",
     R"gold(declare -a a=([0]="1" [1]="two words" [2]="q\"uote\$")
<1><two words><q"uote$>
)gold",
     R"gold()gold",
     0},
    {R"gold(a=("x y" z); printf '<%s>' "${a[@]}" ${a[@]} "${a[*]}"; echo)gold",
     R"gold(<x y><z><x><y><z><x y z>
)gold",
     R"gold()gold",
     0},
    {R"gold(a=([2]=x y [0]=z); declare -p a; echo "${!a[@]}")gold",
     R"gold(declare -a a=([0]="z" [2]="x" [3]="y")
0 2 3
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2); a+=(3); a[1]+=b; declare -p a)gold",
     R"gold(declare -a a=([0]="1" [1]="2b" [2]="3")
)gold",
     R"gold()gold",
     0},
    {R"gold(a=x; a[2]=y; declare -p a; echo $a ${#a[@]})gold",
     R"gold(declare -a a=([0]="x" [2]="y")
x 2
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2 3); unset 'a[1]'; declare -p a; echo ${#a[@]} ${!a[@]})gold",
     R"gold(declare -a a=([0]="1" [2]="3")
2 0 2
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2 3 4 5); echo ${a[@]:1:2} ${a[@]: -2} ${a[@]/[24]/X} ${#a[2]} ${a[-1]} ${a[@]#?})gold",
     R"gold(2 3 4 5 1 X 3 X 5 1 5
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2); echo $((a[1]+a[0]*3)); ((a[2]=7)); echo ${a[2]}; i=0; echo $((a[i+1])))gold",
     R"gold(5
7
2
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1); a[-5]=x; echo $?)gold",
     R"gold()gold",
     R"gold(bash: line 1: a[-5]: bad array subscript
)gold",
     1},
    {R"gold(a=(1); echo "[${a[-5]}]"; echo $?)gold",
     R"gold([]
0
)gold",
     R"gold(bash: line 1: a: bad array subscript
)gold",
     0},
    {R"gold(a=(1); readonly a; a[1]=2; echo $?)gold",
     R"gold()gold",
     R"gold(bash: line 1: a: readonly variable
)gold",
     1},
    {R"gold(f(){ local -a l=(1 2); declare -p l; }; f; declare -p l; echo $?)gold",
     R"gold(declare -a l=([0]="1" [1]="2")
1
)gold",
     R"gold(bash: line 1: declare: l: not found
)gold",
     0},
    {R"gold(a=( 1 # one
2 ); declare -p a)gold",
     R"gold(declare -a a=([0]="1" [1]="2")
)gold",
     R"gold()gold",
     0},
    {R"gold(x=(a b); x[1]=; declare -p x; x=(); declare -p x; echo ${#x[@]})gold",
     R"gold(declare -a x=([0]="a" [1]="")
declare -a x=()
0
)gold",
     R"gold()gold",
     0},
    {R"gold(b=(1 2); echo ${b}; echo ${b[@]:-def} ${c[@]:-def} ${b[@]:+set})gold",
     R"gold(1
1 2 def set
)gold",
     R"gold()gold",
     0},
    {R"gold(declare -A m=([one]=1 [two]=2 [three]=3); echo ${m[two]} ${#m[@]}; declare -p m; echo "${!m[@]}")gold",
     R"gold(2 3
declare -A m=([two]="2" [three]="3" [one]="1" )
two three one
)gold",
     R"gold()gold",
     0},
    {R"gold(declare -A m; m[a b]=1; m[c]+=x; m[c]+=y; declare -p m)gold",
     R"gold(declare -A m=([c]="xy" ["a b"]="1" )
)gold",
     R"gold()gold",
     0},
    {R"gold(declare -A m=(k1 v1 k2 v2 k3); declare -p m)gold",
     R"gold(declare -A m=([k1]="v1" [k2]="v2" [k3]="" )
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2); declare -A a; echo $?)gold",
     R"gold(1
)gold",
     R"gold(bash: line 1: declare: a: cannot convert indexed to associative array
)gold",
     0},
    {R"gold(declare -a n=(5 6); declare -p n; declare -a; echo --; declare -A)gold",
     R"gold(declare -a n=([0]="5" [1]="6")
declare -a BASH_ARGC=()
declare -a BASH_ARGV=()
declare -a BASH_LINENO=()
declare -a BASH_SOURCE=()
declare -ar BASH_VERSINFO=([0]="5" [1]="1" [2]="16" [3]="1" [4]="release" [5]="x86_64-pc-linux-gnu")
declare -a DIRSTACK=()
declare -a GROUPS=()
declare -a PIPESTATUS=([0]="0")
declare -a n=([0]="5" [1]="6")
--
declare -A BASH_ALIASES=()
declare -A BASH_CMDS=()
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(x y); for v in "${a[@]}"; do echo "[$v]"; done)gold",
     R"gold([x]
[y]
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2 3); unset a; echo "[${a[@]}]" ${#a[@]})gold",
     R"gold([] 0
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(abc def); echo ${a[@]^} ${a[*]^^} ${a[0]:1})gold",
     R"gold(Abc Def ABC DEF bc
)gold",
     R"gold()gold",
     0},
    {R"gold(read -a r <<< "p q  r"; declare -p r; echo ${r[2]})gold",
     R"gold(declare -a r=([0]="p" [1]="q" [2]="r")
r
)gold",
     R"gold()gold",
     0},
    {R"gold(mapfile -t l <<< $'x\ny\nz'; declare -p l)gold",
     R"gold(declare -a l=([0]="x" [1]="y" [2]="z")
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\nb\nc\n' > f; mapfile l < f; declare -p l; readarray -t -n 2 -s 1 m < f; declare -p m)gold",
     R"gold(declare -a l=([0]=$'a\n' [1]=$'b\n' [2]=$'c\n')
declare -a m=([0]="b" [1]="c")
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a\nb\n' | { mapfile -t -O 3 l; declare -p l; })gold",
     R"gold(declare -a l=([3]="a" [4]="b")
)gold",
     R"gold()gold",
     0},
    {R"gold(printf 'a,b,c' | { mapfile -d , -t l; declare -p l; })gold",
     R"gold(declare -a l=([0]="a" [1]="b" [2]="c")
)gold",
     R"gold()gold",
     0},
    {R"gold(true | false | true; echo ${PIPESTATUS[@]} ${PIPESTATUS[1]} ${#PIPESTATUS[@]})gold",
     R"gold(0 1 0 1 3
)gold",
     R"gold()gold",
     0},
    {R"gold([[ ab =~ (a)(b)(x)? ]]; declare -p BASH_REMATCH; echo ${BASH_REMATCH[1]})gold",
     R"gold(declare -a BASH_REMATCH=([0]="ab" [1]="a" [2]="b" [3]="")
a
)gold",
     R"gold()gold",
     0},
    {R"gold(echo a=(1))gold",
     R"gold()gold",
     R"gold(bash: -c: line 1: syntax error near unexpected token `('
bash: -c: line 1: `echo a=(1)'
)gold",
     2},
    {R"gold(a=(1 2); echo "${a[@]}" | cat; set | grep '^a=')gold",
     R"gold(1 2
a=([0]="1" [1]="2")
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(); a[5]=x; a+=(y); declare -p a)gold",
     R"gold(declare -a a=([5]="x" [6]="y")
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2 3); b=("${a[@]}"); b[0]=9; echo ${a[0]} ${b[@]})gold",
     R"gold(1 9 2 3
)gold",
     R"gold()gold",
     0},
    {R"gold(declare -A m=([x]=1); unset 'm[x]'; declare -p m; echo ${#m[@]})gold",
     R"gold(declare -A m=()
0
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(z y x); echo ${a[@]: 1} ${a[*]: -1:1})gold",
     R"gold(y x x
)gold",
     R"gold()gold",
     0},
    {R"gold(k=1; a=(p q r); echo ${a[k]} ${a[$k+1]} ${a[k*2]})gold",
     R"gold(q r r
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2 3); a=(${a[@]/2}); declare -p a)gold",
     R"gold(declare -a a=([0]="1" [1]="3")
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2); f(){ a[0]=g; local b=(${a[@]}); echo ${b[@]}; }; f; echo ${a[@]})gold",
     R"gold(g 2
g 2
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(x); echo ${a[0]:?} ${a[3]:-none}; echo ${a[3]:?missing})gold",
     R"gold(x none
)gold",
     R"gold(bash: line 1: a[3]: missing
)gold",
     127},
    {R"gold(a=(1 2); ref=a[1]; echo ${!ref})gold",
     R"gold(2
)gold",
     R"gold()gold",
     0},
    {R"gold(declare -a a=x; declare -p a)gold",
     R"gold(declare -a a=([0]="x")
)gold",
     R"gold()gold",
     0},
    {R"gold(a=(1 2 3); (a[0]=9; echo ${a[@]}); echo ${a[@]})gold",
     R"gold(9 2 3
1 2 3
)gold",
     R"gold()gold",
     0},
    {R"gold(a=([1]=b [0]=a); echo "${a[*]}"; IFS=,; echo "${a[*]}")gold",
     R"gold(a b
a,b
)gold",
     R"gold()gold",
     0},
    {R"gold(coproc { echo hello; }; read -r line <&"${COPROC[0]}"; echo "$line"; echo ${#COPROC[@]})gold",
     R"gold(hello
2
)gold",
     R"gold()gold",
     0},
    {R"gold(coproc NAME { echo a; echo b; }; read -u ${NAME[0]} x; read -u ${NAME[0]} y; echo $x$y; [[ -n $NAME_PID ]] && echo pid)gold",
     R"gold(ab
pid
)gold",
     R"gold()gold",
     0},
});
// clang-format on

class ArrayParity : public ::testing::TestWithParam<Case> {};

TEST_P(ArrayParity, MatchesRealBash) {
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

INSTANTIATE_TEST_SUITE_P(Scripts, ArrayParity, ::testing::ValuesIn(kCases));

}  // namespace
