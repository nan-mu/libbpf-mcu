# JIT 与 XPOST 的调用约定

本文只记录当前代码里的约定。它不是固件已经执行过 JIT 镜像的证明。

## 入口

固件在 `inner_xdp` 里用 `jalr` 进入槽位首地址。`a0` 是 `xdp_md *`。返回值只取 `a0` 的低 32 位。

JIT 序言把 `a0` 当作 BPF `R1` 的低半，并把 `R1` 的高半清零。退出时 `R0` 放在 `a0` 和 `a1`。固件忽略 `a1`。

`xdp_md` 的前两个字段是 `data` 和 `data_end`，各 4 字节，小端。

## 栈

`frame_bytes()` 当前是 592。其中 BPF 栈是 512 字节。其余是保存的寄存器和临时槽。

这些字节从调用方的 `sp` 往下分配。JIT 不切换到另一条栈。592 没有和固件剩余栈空间对过。

## helper

`helper_dispatcher` 是 ilp32 函数。`a0` 是 helper 编号。`a1` 到 `a5` 是 BPF `R1` 到 `R5` 的低 32 位。返回值在 `a0`，JIT 把它零扩展进 `R0`；因此当前不支持 64 位返回值（如 `ktime_get_ns`）或对负 errno 的 64 位有符号比较。

调用点在链接前是 `lui t1, 0; jalr ra, t1, 0`。`link` 把这对指令改成 `helper_dispatcher` 的绝对地址。编号在 `a0` 里，不在地址里。

BPF 到 BPF 的调用直接拒绝。尾调用拒绝。

## map

`lddw` 链接进去的是 map 的 VMR 地址，不是 value 的存储地址。地址 0 会拒绝。

主机差分测试在 VMR 处写 `MAP1` 描述符，value 放在描述符指定的 `storage` 区域。`check_packet` 通过 `packet_world` 按符号名选择模型，不读取对象的 map 段。所有 key 均为 4 字节。`exb_hash` 使用 8 项 HASH，`exb_array` 使用 8 项 ARRAY，两者的 value 均为 4 字节。其余符号（包括 `blacklist`）使用 256 项 ARRAY，value 为 8 字节。固件用 VMR 地址查自己的表。

链接器和 portable 镜像只接受带符号、`src_reg` 为 0 或 `PSEUDO_MAP_FD` 且 `imm` 为 0 的 map 重定位。`link` 检查 `lddw` 那四个字还是 `lui`/`addi` 的占位形状，也检查 helper 的 `jalr` 没有被改写。形状不对就报错。BPF 到 BPF 的调用在 `compile` 就拒绝。

## 内存和算术

半字、字和双字访问都拆成逐字节 `lbu`/`sb` 读写。eBPF 允许不对齐的地址，且 `map` 槽位在当前 `xpost` 分配器中仅保证 1B 对齐，因此 `emit_load_le`/`emit_store_le` 保留逐字节 `lbu`/`sb`。`lw` 和 `sw` 在 2 模 4 的地址上没有作为 JIT 输出。

访存地址当前仅取寄存器的低 32 位，高 32 位不参与寻址，依赖 verifier 保证指针合法。

32 位 ALU 的结果零扩展。除以 0 得到 0。32 位模 0 保留低 32 位并清高 32 位。移位计数对 32 位取低 5 位，对 64 位取低 6 位。这是 RFC 9669 第 4 节的规则。

有符号除法里，最小负数除以 -1 使用绕回除法。RFC 9669 的表没有给这个溢出单独命名。

ALU64 的除法和取模、ALU64 字节交换、原子操作、以及 `jmp32` 的 `ja`、`call`、`exit` 都返回错误。

## 输入前提

JIT 假设输入已经过 eBPF verifier。它不重复 verifier 的检查。

具体是：helper `call` 之后 `R1` 到 `R5` 不再可读，`R0` 在退出前已赋值，`lddw` 的两个字成对出现。JIT 在 `call` 之后会把 `a0` 写成返回值的低半，`a1` 留在 `R1` 的高半。一个读 `R1` 的非法程序在 JIT 上会得到垃圾值，不会报错。这是 verifier 的责任，不是 JIT 的。

## 不由 JIT 保证的事

PREVAIL 通过只说明 eBPF 字节码过了那个检查器。它不检查 RV32 布局、槽位长度或 helper 地址。

参考解释器和 RV32 解释器在同一次改动里写出，共享同一份对 RFC 9669 的理解。两个都拒绝同一段输入时，`check` 记 `inconclusive`，不记通过，因为双方共享的内存上限会让它们一起报错，这不能说明 lowering 一致。

`host_abi::HELPER` 是 `0x4038_0000`，取自固件的 `.xpost.mem`。地址写错不会在主机上暴露，因为 RV32 解释器看到任何 helper 地址都会转给主机模型。

eBPF verifier 不验证链接脚本。入口可执行、槽位容量和 ctx 边界由固件和打包步骤负责。本文件不把这些写成已经在板上测量过的事实。
