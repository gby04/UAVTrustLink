# Deployment

UAVTrustLink 部署在无人机任务站或机载边缘计算单元上。建议把二进制程序、任务配置和机队清单分开管理，程序随版本发布，配置由任务系统按航线生成。

## Components

- Remote CA：签发 ECQV 证书并发布 checkpoint。
- Edge/Witness：缓存 CA 状态，签名 checkpoint，向无人机转交证据包。
- UAVTrustLink：读取任务配置，校验证据包，建立安全会话。
- Flight Controller Adapter：接收 UAVTrustLink 的准入决策，只在 `ALLOW` 时开放遥测或协同控制通道。

## Install

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target install
```

安装后默认配置目录为 `etc/uavtrustlink`。生产环境应由任务系统生成 `mission.conf`，并在起飞前同步到无人机和边缘站点。

## Runtime Contract

UAVTrustLink 的输出可以被上层任务系统作为准入信号使用：

- `ALLOW`：证书、撤销状态、发证证明、checkpoint 和 witness 门限均通过。
- `DENY`：任一安全条件失败，飞控适配层不得开放协同控制通道。
- `WARN`：配置缺省或运行环境能力不足，需要运维确认。

程序不会把边缘节点缓存结果直接作为信任结论，所有证据都由本地验证端重新计算。
