# libbpf-mcu：补齐 XPOST 矩阵乘法 eBPF 程序

在 `nan-mu/libbpf-mcu` 增加通用 `matmul` 程序，使 XPOST 能从正常程序归档中取得它的原始 BPF 对象，以及 AOT、JIT、rBPF 部署输入。沿用 XPOST 已实现的 EXB2 矩阵契约，完整计算运行时输入矩阵。当前性能样例使用 `n=2`，程序仍须支持 `n=1..26`。

本轮在 [a2b9de24 任务书](https://gitea.nas.nan-mu.cc/mcp/libbpf-mcu/src/commit/a2b9de24357e0acec5278593197f1e87be254f29/taskbook.md) 的目标和验收基础上提供可直接接入的 C 参考源码。采用 Gitea `main` 固定版本 `71ec39c0e96063e70301f5fe5d4f41b667019abe`：产物术语见 [GLOSSARY](https://gitea.nas.nan-mu.cc/mcp/libbpf-mcu/src/commit/71ec39c0e96063e70301f5fe5d4f41b667019abe/GLOSSARY.md)；同源 C、地址绑定与版本递增分别遵循 [decisions.md](https://gitea.nas.nan-mu.cc/mcp/libbpf-mcu/src/commit/71ec39c0e96063e70301f5fe5d4f41b667019abe/decisions.md) 的 `standalone-program-source`、`native-image-address-binding`、`release-version` 条目；工具和测试职责遵循 [ADR 0001 Decision](https://gitea.nas.nan-mu.cc/mcp/libbpf-mcu/src/commit/71ec39c0e96063e70301f5fe5d4f41b667019abe/docs/adr/0001-rust-toolchain-boundaries.md#decision)，实际构建、绑定与报告的中间文件遵循该 ADR 的 [Build file lifetime](https://gitea.nas.nan-mu.cc/mcp/libbpf-mcu/src/commit/71ec39c0e96063e70301f5fe5d4f41b667019abe/docs/adr/0001-rust-toolchain-boundaries.md#build-file-lifetime)。

开发仓库：[nan-mu/libbpf-mcu](https://github.com/nan-mu/libbpf-mcu)。实现从更新后的 `main` 建独立 worktree 和任务分支，交付开放 PR，由用户审核。本文不授予合并、创建 tag 或发布 GitHub Release 的权限。

## 目标与范围

本轮完成三项相互衔接的结果：

1. **矩阵程序：** 新增 `experiments/exec_bench/matmul.c`，接受既有 EXB2 请求，正确写出整个矩阵和响应头，并拒绝非法请求。
2. **正常产物：** 单程序构建和默认全量构建均包含 `matmul`；正式归档保留原有程序并新增 `matmul.7z`，提供下文规定的原始对象及三个部署模式。
3. **可核对的交接：** 软件验收证明实际生成的程序执行了矩阵计算，归档完整，绑定及容量满足所引用的消费者条件；记录真实提交、产物摘要和仍待下游完成的验证。

使用 `implement` 沿现有 C、构建、归档入口实现；使用 `tdd` 接入下文的独立预期和反例。实现结束后直接运行本轮软件验收，无需再等待人工启动。真机烧录、性能采集、数据库写入以及 XPOST profile/runner 修改由后续 XPOST 任务承担。不同输入规模的性能扫描仍延期；功能边界验证不属于性能扫描。

## 已核实的入口与版本

已完成的源码、发布清单和消费入口核查见 [缺件基线](tests/matmul-coverage-baseline.md)。直接复用该记录中的缺项与接入结论，不重复开展同范围调查；它不构成新程序的构建、模拟器或硬件测试通过证据。下表定位本轮使用的契约。

| 对象 | 固定依据及本轮用途 |
| --- | --- |
| libbpf-mcu 基线 | `ce6693a5aa8c8dea259e28e5aa4521a162f7f671`。读取 [AGENTS.md](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/AGENTS.md) 和 [产物约定](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/docs/artifacts.md)，保持既有编译、索引与归档职责。 |
| XPOST 矩阵语义 | `c6d14bdd4083b1ab4b34d568ccd4bbf6b4ccef72` 的 [matmul.rs](https://github.com/nan-mu/xpost/blob/c6d14bdd4083b1ab4b34d568ccd4bbf6b4ccef72/examples/exec_bench_hal/src/workloads/matmul.rs)、[EXB2 外层执行](https://github.com/nan-mu/xpost/blob/c6d14bdd4083b1ab4b34d568ccd4bbf6b4ccef72/examples/exec_bench_hal/src/lib.rs) 和 [runner 固定向量](https://github.com/nan-mu/xpost/blob/c6d14bdd4083b1ab4b34d568ccd4bbf6b4ccef72/xpost-test/common/src/exam/exb2.rs)。它们分别确定矩阵、响应/错误和消费者字节预期。 |
| 消费者装载条件 | `4a84f2e19eedf0f50bf164fa76e121ace0f87320` 的 [exec_bench 配置](https://github.com/nan-mu/xpost/blob/4a84f2e19eedf0f50bf164fa76e121ace0f87320/examples/exec_bench/Cargo.toml)、[profiles.toml](https://github.com/nan-mu/xpost/blob/4a84f2e19eedf0f50bf164fa76e121ace0f87320/profiles.toml) 和 [deployment.rs](https://github.com/nan-mu/xpost/blob/4a84f2e19eedf0f50bf164fa76e121ace0f87320/xpost-agent/src/deployment.rs)。用于下面的容量边界及生产者/消费者交接。 |

XPOST 已有矩阵 HAL，非 HAL 程序集合尚未包含 `matmul`。本轮应补齐生产者，不能把下游尚未接通的模式写成已有端到端结果。上述固定版本用于定位契约；执行者记录实际实现基线，若更新后的基线在相关行为上发生变化，指出具体差异后调整受影响的检查。

## 1. 实现 EXB2 matmul

直接采用已提供的 [matmul.c 参考源码](references/matmul.c)，将其接入 `experiments/exec_bench/matmul.c`。附件已经包含经典三重循环矩阵算法、EXB2 输入校验、完整输出、轮次/digest 和 XDP 入口；本轮作者只编写算法与协议代码，未进行编译、PREVAIL、测试或设备验证。执行者按后续构建与产物要求完成接入；若现有工具链需要调整边界证明或代码生成写法，保持下文数学与字节契约，并记录具体改动理由。

参考源码沿用现有 [bsort.c](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/experiments/exec_bench/bsort.c) 的独立 C、`exec_entry(struct xdp_md *)`、边界检查和 little-endian 读写方式。矩阵位于输入和 Scratch，栈上只保留标量；程序不引入 map 或 helper 依赖。

### 请求与计算

缓冲仍精确为 **8258 字节**：64 字节 EXB2 Header、Input、Scratch、Padding。Header 字段位置和校验遵循上表的 EXB2 外层执行；矩阵专属字段如下。

| 字段或区域 | 规定 |
| --- | --- |
| task / variant | `task=7`，`variant=0` |
| 规模与轮次 | `1≤n≤26`；`1≤rounds≤65536` |
| Input | 完整 A 后接完整 B；行优先 little-endian u32；精确 `8*n*n` 字节 |
| 输入元素 | 每个 u32 的值在 `0..255`，必须检查所有元素，不能截断高位后接受 |
| Scratch | 完整 C；行优先 little-endian u32；精确 `4*n*n` 字节 |
| 计算 | 经典 `C[i,j] = sum(A[i,k] * B[k,j], k=0..n-1)`，三重循环、O(n³) |
| 最后一轮结果 | `lo=C[0,0]`，`hi=C[n-1,n-1]` |
| 成功响应 | `status=0`，`completed=rounds`，最后结果和全部轮次 digest；XDP action 为 `2` |

输入是运行时数据，不能写死 `2×2` 或已知结果。可以选择满足契约的遍历顺序、局部累加器和边界证明写法；不要求复制 HAL 的具体循环组织。最大累加值为 `26*255*255=1,690,650`，使用明确的无符号整数计算。

每轮必须从原始 A、B 重新计算并写出整个 C。保留输入读取、乘加和 Scratch 写入在轮次内的可观察性，结合优化后的产物确认；只计算一次 C 再循环更新 digest 不满足实验语义。请求在一次调用期间由调用方保持不变。

digest 按 u32 运算：

```text
d = seed XOR 0x811c9dc5
每轮 r 从 0 开始：
    完整计算 C，得到 lo、hi
    d = (rotl32(d, 5) XOR lo) + (hi XOR r XOR 0x9e3779b9)
```

加法按模 2³² 回绕。只修改 Header 的响应字段（offset 36..55）和 Scratch；A、B、Padding、保留字段及其他请求头字节保持原样。成功 action `2` 与 Header.status `0` 是不同字段，不能复制 HAL 的调用返回值 `0` 作为 XDP 成功 action。

### 拒绝非法请求

入口长度不是 8258 字节时返回 `XDP_ABORTED=0`，缓冲保持不变。长度正确但内容非法时，同样返回 action `0`，将对应错误码写入 Header.status，并将 completed、lo、hi、digest 清零；Input、Scratch、Padding 保持不变。

| 错误 | status |
| --- | ---: |
| magic 错误 | 1 |
| version/header length 错误 | 2 |
| task 错误 | 3 |
| n、rounds 或任一输入元素越界 | 4 |
| reserved 非零，或 Input/Scratch 声明长度不符 | 5 |
| variant 非零 | 6 |

保持固定 EXB2 的先后检查关系：magic、version/header、task、reserved、n/rounds、variant、长度与边界、全部输入值。所有请求校验完成后才写矩阵，避免在输入末尾发现非法元素时留下部分结果。索引和长度计算须先确认 n 合法，避免溢出或越界指针。

## 2. 接入构建与程序归档

`mcu_project::program_sources()` 会自动发现 `experiments/*/*.c`，因此复用现有入口：

```sh
cargo run --locked -p mcu -- build -c matmul
cargo run --locked -p mcu -- build
cargo run --locked -p mcu-object -- verify --build-dir build
```

同一份独立 C 分别使用两个现有 SDK：BPF 经真实 PREVAIL 接受后原样保留对象；AOT 是同源 C 的 RV32IMC 原生编译；JIT 和 rBPF 来自已验证 BPF。不要改变这些职责。

`matmul.7z` 内按现有程序归档布局提供：

| 成员 | 含义 |
| --- | --- |
| `matmul.c`、`report.md`、`index.toml` | 实际编译源、现有报告、唯一程序索引 |
| `objects/matmul_bpf.o`、`objects/matmul_rv32.o` | 原始 BPF 与 AOT 可重定位参考对象 |
| `images/llvm-aot.bin`、`images/llvm-aot.json` | AOT image 与 layout |
| `images/jit.bin`、`images/jit.json` | JIT image 与 layout |
| `images/ebpf.bin`、`images/ebpf.json` | rBPF image 与 layout |

索引中三个模式名称仍为 `llvm-aot`、`jit`、`ebpf`。原始 BPF 对象不是第四个部署模式。保持 index v3、portable image v1 和 Compact ELF V0；零基址 native image、成员路径、长度、摘要和 fixup 规则沿用现有格式，不要求无 map/helper 的程序人为制造 fixup。

当前 [tools/src/release.rs](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/tools/src/release.rs) 的 `programs()` 将正式程序数固定为 12；[mcu-project](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/crates/mcu-project/src/lib.rs) 的集合测试及 [pipeline.rs](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/crates/mcu/tests/pipeline.rs) 的 L4 计数也依赖该集合。更新相关校验、期望与当前使用文档，使完整集合为原 12 个正式程序加 `matmul`，每项三个模式，共 13 个程序、39 个部署输入。继续排除 diagnostics/unused，不能以少一个旧程序、重复包或放松成员校验凑数量。数量从权威程序集合派生，并独立核对成员；集合的实现组织由执行者选择。

从干净的实现提交构建完整集合，使用既有 `release prepare` 和 `release verify` 生成并解包检查本地归档及 `release.json`。该入口要求完整集合，不能只构建 matmul 后把缺少其他归档当作无关失败。代码与文档中的十二程序假设只修改本轮实际受影响处。

## 3. 软件验收与交接证据

使用 `tdd` 将以下可观察行为接到现有 Rust 测试、fixture 和诊断入口，不新增 `mcu test` 子命令或独立测试脚本；适用的软件执行器仍可按环境选择。需要修复真实失败时用 `diagnosing-bugs` 沿输入、产物与执行路径定位。验收以运行结果和原始证据为准，不能用文件存在、编译成功或两个执行器结果相同代替独立数学预期。

### 完整输出与边界

固定消费样例：

```text
n=2, rounds=3, seed=1, variant=0
A=[[1,2],[3,4]], B=[[5,6],[7,8]]
Input length=32, Scratch length=16
C=[[19,22],[43,50]]
status=0, completed=3, lo=19, hi=50, digest=0x91eee432
XDP action=2
```

按 runner 的构造设置请求：Padding 为 `0xcc`，Header 清零后填字段并设 status 为 `0xffffffff`，Scratch 初值为 `0xa5`。比较完整 8258 字节响应；C 位于 offset 96..111，输入与 Padding 必须保持不变。

另用独立的行列求和参照覆盖 `n=1、3、26`，包含非对称矩阵、单位矩阵、零矩阵和全 255 矩阵。参考不调用被测 kernel，也不从被测输出生成期望。检查每一个 C 元素，不能只核对 lo/hi/digest。覆盖 `rounds=1` 及多轮，并改变 seed 和 Scratch 初值；对相同请求重复调用，确认响应字段和重新计算语义。

分开检查最大 n 和最大 rounds，避免无目的地执行两者的笛卡尔积；例如最大 n 用少量轮次，`rounds=65536` 用 `n=1`。拒绝 `n=0、27`、`rounds=0、65537`、错误 task/variant、错误长度、错误通用头字段，以及 A 或 B 中值为 256 的元素。至少有一例把非法元素放在输入末尾并预填 Scratch，证明失败不会留下部分矩阵。短于和长于 8258 的请求均需观察无写入拒绝。

### 必须执行实际产物

1. 真实 Clang/PREVAIL 验证新 BPF；记录编译版本、验证结论和原始对象摘要。
2. 对 raw BPF、生成的 JIT、rBPF image 和 AOT image，分别提供有效 EXB2 输入的实际软件执行证据，至少包含上述固定样例及能证明通用 n 的非 2×2 样例。语义边界集按相关执行路径覆盖，明确每项证据针对哪个对象、模式与输入。较大输入的每项功能检查记录实际执行载体及指令预算；执行器没有指令上限时明确说明，不能将软件执行结果记为 MCU 性能结果。
3. AOT/JIT 的绑定字节比较、raw BPF 的 PREVAIL 接受和 rBPF 的格式校验各自记录。它们不能代替矩阵语义执行。RV32 模拟器、QEMU 或其他适用软件执行器由执行者根据现有环境选择；程序正文来自待交接产物，不能只运行另一份重编译的 C 参考后声称产物已运行。
4. 复用 [mcu-jit 的 known-answer 接口](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/crates/mcu-jit/tests/xdp.rs)（`--packet-file`、`--expect-packet-file`、`--expect-return`）。其默认分支只给普通短包；新增源被自动发现而仅验证 ABORT，不能覆盖本目标。
5. 将 matmul 接入现有独立 rBPF Oracle 的 [固定源列表](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/jit/oracle/build.rs) 和差分测试，使用有效矩阵向量。其他适用的软件执行器可以补足不同产物的验证，但须说明独立性与覆盖。unsupported、inconclusive 或未执行不得记为通过；无关历史故障单列，不因此扩大到修复整个 Oracle。

运行仓库要求的 `cargo test --locked --workspace --exclude xpost-jit-oracle`、`git diff --check` 和本轮适用的真实工具链检查，参照 [tests/README.md](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/tests/README.md)。沿用 L4 的全量归档与两布局对照，一次运行已覆盖的检查不另行重复。测试代码和 fixture 放在现有测试结构，证据放入现有 PR/审计位置。

### 绑定、容量与下游边界

对新增 matmul 的三个模式记录原始 image 大小、封装后容器大小、目标布局和摘要。按已引用的 exec-bench 消费者条件核对：

- 装入槽的 payload 不超过 `0x3000 = 12,288 B`；
- 完整冷 XDP ELF 容器不超过 `0x4000 = 16,384 B`。

这两个限制仅对应上述 exec-bench 版本。复用现有 binder 和布局对照；用于尺寸检查的合成地址明确标为测试布局。现有 L4 使用 `0x5000` 的测试槽，只能证明该测试布局可绑定，不能替代此容量检查。超限必须记录具体模式、实测大小及差额，并将该兼容项判为未通过；保留完整矩阵语义，不擅自扩大 XPOST 固件槽或把测试容量改大来通过。

本轮不编译或改动 XPOST 固件。后续 XPOST 任务从正式 Release 取得归档，经 agent 的正常解析与绑定入口，使用实际 Firmware ELF 的 XPM1/槽节布局完成部署、功能核对和性能采集。生产者侧的模拟执行、绑定和容量结论不等于该端到端过程已经完成。

## 独立模型验证要求

将本任务书、其中固定的源码契约、最终 PR head、真实归档及上述运行证据交给未参与实现的现有独立 Reviewer，使用 `code-review`。实际执行审查对照开头固定的原任务书、本轮修订及共享记录，核对仍有效的原始目标，不得仅审最后一次局部改动。缺件基线只复用其已观察结论，新增程序与产物仍按本轮要求验收。

验证者独立回答：

1. 从 `matmul.c → mcu build → BPF/PREVAIL、同源 AOT、JIT/rBPF → index/report → archive` 追踪，程序、对象和归档是否同源且身份可核对；原有正式程序是否完整保留。
2. 是否接受运行时 `n=1..26` 和全部合法矩阵；固定样例、非 2×2 样例、每个输出元素、头字段和保持区域是否符合独立预期。只写首尾元素或预存 n=2 答案应判失败。
3. 优化后产物是否每轮进行读取、乘加和矩阵写入；仅增加 completed/digest 的实现应判失败，即便最后响应字节相同。
4. 错误输入是否在计算前被拒绝；末尾非法元素是否仍保持整个 Scratch。action、Header.status 和完整输出是否各自正确。
5. 有效矩阵请求是否真正进入所有承诺模式的实际产物；仅短包 ABORT、两个同源执行器一致、绑定字节一致或 unsupported 均不足以证明计算通过。样例预期是否独立于被测实现。
6. 两项消费者容量、绑定依据与下游承接是否清楚；大测试槽通过不能判当前消费者兼容，生产者验收不能判真机实验完成。

逐项给出通过、失败、阻塞或不适用，附固定版本、代码位置、输入、产物摘要与真实输出。注明实际模型/角色、独立性和覆盖边界；缺证据不得判通过。只重审修复影响的部分并核对最终 head。无法取得独立验证时保留待审 PR 并报告阻塞。

## 交付

使用 `pr` 撰写英文 PR，写明本轮改动、实际执行与复用的验收、独立审查结论和未完成项；新增和修改的开发文档使用英文。提供开放 PR，等用户审核。交接可定位的本地程序归档、`release.json`、来源提交及摘要，使后续发布流程能复用已经核实的来源；不要把不存在的新 Release 写为可下载。

合入并获发布授权后，由维护者按现有正式流程从干净 `main` 启动新的 v0.1 patch Release，确定实际 tag 并提供 `matmul.7z`，不复用或覆盖 v0.1.2。后续承接任务为 Gitea `mcp/xpost:pr47`，以真实 Release 的 tag/commit/资产摘要为输入，补齐 AOT、JIT、rBPF 矩阵 profile 和实验；正式包可下载前该下游任务保持待执行。本轮交付状态应分别说明程序、产物、软件验收以及尚待下游完成的设备验证。

