# envoy-listener-filter-chain-validator

离线推演 Envoy listener 的 filter chain 命中、transport protocol 解析与失败恢复。

## 重要说明：不连接代理

本工具**不会启动监听端口、不会建立任何 TCP/TLS 连接、也不会向 Envoy 或其它代理发送流量**。
所有输入（listener 配置、连接五元组、TLS 元数据、PROXY protocol 头、失败事件）都由调用方以
普通 JavaScript 对象提供，引擎在内存中按 Envoy listener 的语义逐步推演，输出每个连接命中的
filter chain、解析出的协议以及短路/恢复路径。它只用于配置评审和故障复盘。

## 运行环境

- Node.js `24.16.0`（`package.json` 的 `engines` 已约束）
- 零第三方依赖，仅使用 Node 内置模块（`node:test`、`node:assert`）

## 使用方式

```bash
node --test        # 运行全部测试
npm test           # 等价于 node --test
node src/demo.js   # 打印内置场景的推演结果
```

## 输入模型

`evaluateConnection(listener, connection)` 接收两个对象：

- `listener`
  - `listenerFilters`：有序的 listener filter，支持
    - `envoy.filters.listener.proxy_protocol`
    - `envoy.filters.listener.tls_inspector`
    - `envoy.filters.listener.original_dst`
  - `filterChains`：有序的网络 filter chain，每条包含 `match` 匹配条件和 `filters`
    （`http_connection_manager` 解析为 `http`，`tcp_proxy` 解析为 `tcp`）
  - `match` 支持 `transportProtocol`、`serverNames`（含 `*.` 通配）、
    `applicationProtocols`（ALPN）、`destinationPorts`、`sourcePrefixes`（CIDR）
  - `match` 为空对象的 chain 视为 fallback chain，最多允许一条
- `connection`
  - 连接元数据：`sourceIp/sourcePort/destinationIp/destinationPort`、`metadata`
  - `events`：按到达顺序排列的事件，类型包括
    - `proxy_protocol`：`ok/version/sourceIp/...`，`ok:false` 表示坏头
    - `tls`：`ok/detected/serverName/alpn`，`ok:false` 表示握手检查失败
    - `original_destination`：`ok/destinationIp/destinationPort`
    - `filter_failure`：网络 filter 运行期失败，按 `filter/filterName` 关联
  - `intendedProtocol`：该连接期望的 L7 协议（`http`/`tcp`），用于判定错误协议
  - `extraMetadata`：filter 运行期写入的 metadata，用于验证重复写入处理

## 推演语义

1. 先做静态校验：未知/缺失 filter、`tls_inspector` 排在 `proxy_protocol` 之前、
   chain 重名、多条 fallback chain、空 filter chain 等都会进入 `validationErrors`。
2. listener filter 按配置顺序执行：
   - `proxy_protocol` 坏头或缺失事件属于**致命错误**，立即短路，不再匹配 chain。
   - `tls_inspector` 失败（含错误顺序下读到 PROXY 头字节）是**可恢复错误**，
     transport protocol 回退为 `raw_buffer`，并记入 `recoveryOrder`。
   - `original_dst` 失败时回退到 listener 自身目标地址，同样记入 `recoveryOrder`。
3. filter chain 按配置顺序做首个命中匹配；全部未命中时使用 fallback chain；
   连 fallback 都没有则返回 `NO_FILTER_CHAIN_MATCH` 并短路。
4. 命中 chain 后顺序执行网络 filter；`filter_failure` 会中止该 chain，
   短路路径（`shortCircuit.path`）记录经过的每一步。
5. 重复 metadata 采用**首次写入保留**，重复事件只消费第一次，二者都会输出诊断。

## 输出字段

每个连接的结果包含：

- `matchedChain`：命中的 chain 名称及命中方式（`first_match`/`fallback`/`none`）
- `protocol`：最终解析协议（`http`/`tcp`/`none`）
- `wrongProtocol`：实际协议与 `intendedProtocol` 不一致时为 `true`
  （例如错误顺序下 HTTP 请求被 fallback 到 `tcp_proxy`）
- `shortCircuit`：短路阶段、终止位置、完整路径和错误码
- `recoveryOrder`：可恢复失败的回退顺序（如 `tls_inspector -> raw_buffer`）
- `duplicateMetadata` / `duplicateEvents`：重复写入与重复事件诊断
- `trace`：每个阶段的逐步执行轨迹，便于复盘 filter 顺序错乱
- `validationErrors`：listener 配置层面的静态错误

## 目录结构

```
src/
  engine.js                 # 主入口：evaluateConnection / evaluateAll
  validator.js              # listener 静态校验
  matcher.js                # filter chain 条件匹配与 fallback 选择
  cidr.js                   # sourcePrefixes 的 CIDR 匹配
  metadata.js               # 重复 metadata / 重复事件处理
  network-filters.js        # HCM / tcp_proxy 协议解析与失败短路
  listener-filters/         # 三个 listener filter 的推演逻辑
  fixtures.js               # 内置正确/错误顺序 listener 与连接场景
  demo.js                   # 可执行的场景演示（纯内存，无网络 IO）
test/                       # node:test 测试：PROXY protocol、TLS、filter 失败等
```
