# 内网部署经验与红线（2026-12-31 实战复盘）

> 来源：2026-12-31 内网部署实战复盘（audit 0.5.0-de6bc31 + Langfuse 4.107.0）。
> 未来生成部署文档或协助内网排障时，**先读本文**，逐条对照。

## 环境约束（硬事实，勿试错）

| 项 | 事实 |
|---|---|
| 内网电脑 | **无法访问 Docker Hub**（无 registry mirror）；Windows 侧无 Docker、禁止安装残留；合规上不允许从 Windows 侧做任何外联测试 |
| 内网电脑 Docker | 仅在 **WSL2 Ubuntu** 中运行；构建与打包全部在 WSL2 内完成 |
| GitHub | 内网电脑**只能拉取，不能推送**；代码与镜像的流向：外网电脑改代码/拉镜像 → GitHub / tar.gz → 内网电脑 → 打包 tar.gz → JumpServer 人工上传 → 服务器 `/tmp` |
| 服务器 | 无法联网，只能 JumpServer 人工粘贴命令操作；单节点 ClickHouse（clickhouse/clickhouse-server:25.12），**没有也不需要**独立 ZooKeeper 容器 |

**推论**：凡 Docker Hub 上的第三方镜像（Langfuse 等），一律由外网电脑 `docker pull` + `docker save | gzip` 打包，内网电脑 `docker load`。web 与 worker 必须同版本打进同一个 tar.gz。

## 单节点 ClickHouse 上升级 Langfuse 的"三件套"

Langfuse ≥ 4.107.0 的 ClickHouse 迁移使用 `ON CLUSTER default` 语法与 `ReplicatedMergeTree` 引擎，三个前置条件缺一不可：

1. **ZooKeeper/Keeper**（`ON CLUSTER` 语法需要）
2. **`default` 集群定义**（`ON CLUSTER default` 要能找到成员）
3. **`{shard}` / `{replica}` 宏**（ReplicatedMergeTree 的 ZK 路径 `/clickhouse/tables/{uuid}/{shard}` 需要解析）

三者已通过仓库内 `deploy/clickhouse-keeper.xml` + compose 中 clickhouse 服务的挂载一次性解决（ClickHouse 25.12 自带内置 Keeper，无需额外容器）。**每次重建 ClickHouse 容器都必须带上这个挂载**，否则 langfuse-web 启动即 `Exited (1)`：

- `code 139: There is no Zookeeper configuration in server config` → 缺 Keeper
- `code 139: No macro 'shard' in config` → 缺宏

## ClickHouse 迁移脏标记的处理

迁移状态记录在 ClickHouse 的 **`default.schema_migrations`** 表（version / dirty / sequence），**不是** Postgres 的 `_prisma_migrations`（Postgres 侧迁移通常完整，先别动它）。

失败的迁移会留下一条 `dirty=1` 且没有对应 `dirty=0` 的记录，迁移 runner 检测到后拒绝继续。修复：

```sql
-- 查看脏记录
SELECT * FROM default.schema_migrations ORDER BY version DESC FORMAT Vertical;

-- 删除脏记录让该版本重跑（mutations_sync=2 同步执行）
ALTER TABLE default.schema_migrations DELETE
WHERE version = <N> AND dirty = 1
SETTINGS mutations_sync = 2;
```

迁移是**逐条推进**的：修好一个障碍、重建 langfuse-web，迁移从失败点继续，可能又卡在下一条——"清脏标记 → 重建 → 看日志 → 修配置"循环数轮是正常节奏。

## .sha256 校验文件的换行符

Windows/PowerShell/Windows-Python 生成的校验文件可能带 `\r\n`，Linux 侧 `sha256sum -c` 会把 `\r` 当文件名的一部分而报 `No such file or directory`。服务器上先修复再校验：

```bash
sed -i 's/\r$//' /tmp/<文件>.sha256
sha256sum -c /tmp/<文件>.sha256
```

根因规避：在外网电脑打包时，sha256 一律在 **WSL bash** 里用 `sha256sum` 生成（原生 LF），不要用 Windows 侧工具生成。

## 会话页 503 的因果链

audit-api 的 `/v1/sessions` 在 `trace_store=langfuse` 时向 Langfuse 拉取会话数据；Langfuse 不可达时 `httpx.HTTPError` 被捕获并返回 503「会话数据源暂时不可用」。因此：

- **Langfuse 挂了 → 会话页 503，其余功能正常**——先查 Langfuse 容器，不要重启 audit-api；
- Langfuse 恢复后 503 **自动消失**，无需任何操作。

## 排障时先查什么

1. `docker ps` —— 容器是否 Exited / 重启循环；
2. `docker logs <容器> --tail 50` —— 启动即退出的容器看最后几行（迁移错误通常在这）；
3. 掩码网关日志 `grep -i 'forward fail'` —— Langfuse 转发失败计数；
4. `df -h /` 与 `df -i /run` —— 磁盘与 inode（inode 满会导致全服务器容器无法重建）。
