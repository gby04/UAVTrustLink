# UAVTrustLink

UAVTrustLink 是面向无人机野外相遇、临时编队和边缘巡检任务的现场互信控制台。系统使用 TinyPKI v1.0.0 作为底层 PKI 核心，把 CA 签名 checkpoint、边缘 witness 策略、ECQV 证书、撤销证明、发证证明和会话密钥协商组合成一次可审计的准入决策。

无人机在野外任务中经常无法实时连接中心 CA。UAVTrustLink 的运行方式是：远端 CA 负责签发证书并发布 checkpoint，边缘站点担任 witness 并缓存状态，无人机相遇时交换证据包和握手绑定消息，双方在本地完成身份、状态、发证历史和 witness 门限验证。验证通过后，系统建立 SM2/SM4 保护的安全遥测通道；证据被篡改、checkpoint 过期或 witness 不满足策略时按失败闭锁处理。

## Product Shape

UAVTrustLink 不是最小集成样例。仓库包含可执行程序、任务配置、机队清单、安装规则、CI、部署说明和运维手册。程序启动时读取 `config/mission.conf`，输出可读运行日志，也可以通过 `--json` 输出结构化决策记录，方便接入飞控网关、任务平台或边缘日志系统。

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target uav_trustlink -j 2
./build/uav_trustlink --config config/mission.conf
```

本地联调 TinyPKI 源码时可使用：

```bash
cmake -S . -B build -DUAVTRUSTLINK_TINY_PKI_PATH=/path/to/TinyPKI
```

默认发布依赖固定到 TinyPKI v1.0.0。

## Runtime

```bash
./build/uav_trustlink --config config/mission.conf --json
```

典型输出包含配置加载、CA签发、checkpoint 导入、双方证据包验证、安全会话建立、遥测加密恢复和篡改证据拒绝。最后的决策记录会给出任务、对端、是否失败闭锁和 checkpoint 窗口。

```json
{"product":"UAVTrustLink","mission":"mission-corridor-7","local":"DRONE-A","peer":"DRONE-B","decision":"ALLOW","fail_closed":true,"max_checkpoint_age_s":300}
```

## Deployment Files

- `config/mission.conf`：任务、无人机、走廊、边缘 witness 和失败闭锁策略。
- `config/fleet.csv`：机队角色和任务范围清单。
- `docs/deployment.md`：边缘站点和无人机侧部署步骤。
- `docs/operator_runbook.md`：现场运行、日志检查和故障处理流程。
- `docs/security_model.md`：信任边界、拒绝条件和运维注意事项。

## Safety Defaults

UAVTrustLink 默认启用失败闭锁。配置文件缺失时会使用内置安全默认值并给出警告；证据包篡改、旧状态、witness 不满足策略或证书撤销都会导致拒绝。边缘节点只转交材料，最终接受条件由本地验证端重新计算得出。
