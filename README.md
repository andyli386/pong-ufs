# NativeUfs

SM8475 UFS 主控制器传输层与 SMMU takeover：为 XNU 提供根卷传输。SHNGROOT 窗口写入由启动参数控制。

## 适配硬件

- SM8475 UFS host：`0x01d84000`、长度 `0x3000`，GCC UFS 页 `0x187000`
- SMMU stream ID `0xe0`，UFS 中断 SPI 265
- 根布局只接受 SHNGROOT v1，强制 OS / SystemOS / Data 三个窗口，块大小 512、flags 1

## 仓库关系

Pong 专属实现，上游没有对应组件（`UniXNU/ShengUfs` 是 SM8550 的另一套）。

## 说明

- `RootLayout.h` 决定只读根卷布局；`SmmuTakeover.h` 与 `PongPower`、`PongUsb`、`PongWifi` 共用。
- `NativeUfs.cpp`、`PongUfsTransport.cpp` include `../PongProbe.h`，该头由 UniXNU-pong 的 `drivers/` 提供，独立 clone 时缺失。

构建、接口与组件目录见 [UniXNU 组件目录](https://unixnu.com/reference/components)，板级输入与编译入口在 [UniXNU-pong](https://github.com/Chengdong-Yu/UniXNU-pong)。

在 Thor 的指定槽位通过完整的 MDT 和 27 个固件分片校验后，后台线程将 5,884 字节 PAS4 元数据写入内核预留的低地址暂存区，并回读核对。真机结果由 `THOR MODEM FW V182` 记录。 回读成功后，线程关闭固件读取窗口并通知已链接的 PongPower 重新读取 SMP2P 状态。

`pong_thor_modem_load_firmware` 给持有 PAS 会话的调用方提供指定槽位的 ELF32 分段装载接口。调用方传入板级 MPSS 窗口与写入回调。接口重新验证 GPT、MDT 和分片摘要，按段内偏移交付文件字节与 BSS 清零范围，跳过段间空洞；传输中止或摘要失败时，调用方须丢弃此轮内容。常规启动先运行同一段遍历，记录装载布局并暂存元数据。PAS 启动侧接入前，常规启动只校验布局。

## 实现细节

### 文件

- `NativeUfs.cpp`：`IOService` 前端。映射 GCC UFS 页与 host 寄存器窗口，取得 SMMU stream ID `0xe0`，注册 UFS 中断，然后交给传输层。
- `PongUfsTransport.cpp`：`pong_ufs_transport_start` 的板级实现，负责时钟、PHY 与设备初始化序列。
- `RootLayout.h`：userdata 里 SHNGROOT v1 的解析器，包含 LUN 0 GPT 与根镜像清单，强制 OS / SystemOS / Data 三窗口。
- `RootQueue.h`、`RootCommands.h`、`TransferPoll.h`、`RootTransportLayout.h`：队列接管、命令路径、单槽完成策略与 UCD/PRDT/DMA 布局；宿主故障注入工装复用同一份代码，只替换 MMIO 与同步原语。
- `RootDiagnostics.h`：被动快照格式化，不做任何信任或发布判断。
- `SmmuTakeover.h`：从 UEFI 接过 SMMU 的上下文编程，PongPower、PongUsb、PongWifi 共用。

### Thor 原厂 NV

`pong_ufs_factory_nv` 为 RMTFS 提供 Thor LUN 5 的四个分区级只读接口，
依序对应 `modemst1`、`modemst2`、`fsg` 和 `fsc`。首次请求前在现有 UFS
控制器锁内校验容量和主备 GPT，两份分区表需一致并通过 CRC。读取按分区
边界和 128 KiB 请求上限约束。数据服务和真机读取尚待验证。

## 许可

`LICENSE` 为 BSD-2-Clause-Patent。每个源文件的 SPDX 声明为准。
