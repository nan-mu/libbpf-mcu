# 缺失的是 matmul 程序与三种发布产物

2026-11-29，任务书作者及独立只读调查者核对 libbpf-mcu `ce6693a5aa8c8dea259e28e5aa4521a162f7f671`、其 v0.1.2 Release，以及 xpost `4a84f2e19eedf0f50bf164fa76e121ace0f87320`。这是源码、发布清单与消费入口核查，没有编译新程序或运行新实验。

## 实际观察

- [libbpf-mcu EXB2 目录](https://github.com/nan-mu/libbpf-mcu/tree/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/experiments/exec_bench)只有 noop、prime、log2、copy、fletcher32、bsort、strcmp；完整 Git tree 未找到 matmul C。
- [v0.1.2 Release](https://github.com/nan-mu/libbpf-mcu/releases/tag/v0.1.2)的十二个程序归档中没有 matmul。tag 指向上述提交。
- [XPOST HAL 列表](https://github.com/nan-mu/xpost/blob/4a84f2e19eedf0f50bf164fa76e121ace0f87320/xpost-test/common/src/exam/exb2.rs#L8-L20)包含 matmul；XPOST 三个模式使用的列表排除了它。因此这两个集合的差集是一项。
- [正式源发现](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/crates/mcu-project/src/lib.rs#L64-L83)扫描 experiments 下的 C；[Release 准备](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/tools/src/release.rs#L65-L75)另外限制十二个唯一程序。新增源不能单独解决正式发布。
- [JIT XDP 测试](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/crates/mcu-jit/tests/xdp.rs)按程序选择 known-answer；[Oracle build](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/jit/oracle/build.rs)和[差分测试](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/jit/oracle/tests/differential.rs)也有显式程序选择。只枚举到新增 C 不是其语义已被验证的证据。
- [L4](https://github.com/nan-mu/libbpf-mcu/blob/ce6693a5aa8c8dea259e28e5aa4521a162f7f671/crates/mcu/tests/pipeline.rs)使用较大的测试布局；[真实 exec carrier](https://github.com/nan-mu/xpost/blob/4a84f2e19eedf0f50bf164fa76e121ace0f87320/examples/exec_bench/Cargo.toml#L19-L27)的容量需要独立核对。

## 复用范围

直接复用“当前缺少 matmul、正式集合与验证入口需要扩展”的失败基线。当前没有 matmul 构建失败证据，不能虚构其原因是 PREVAIL、编译器或槽容量。新增源的语义、PREVAIL 接受、归档、绑定及消费能力均由本轮实现后的证据确认。若开始执行时上游已出现同一程序，核对其提交和实际产物后只补仍缺的部分。

