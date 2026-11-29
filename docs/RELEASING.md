# 版本与发布

## 分支规则

- `main` 受保护：只能通过 PR 合并，禁止直接推送、强推和删除，对管理员同样生效。
- 合并前 CI 必须通过：`Tests and smoke`、`Frontend build`、`Container image build`。
- 目前不要求审批，PR 作者可以自己合并；PR 上未解决的评论会阻止合并。

## 版本号规则

格式是 `v<主版本>.<次版本>.<修订号>[-<预发布标识>]`。

| 示例 | 含义 |
|---|---|
| `v0.1.0` | 正式版：Release 正常发布，离线包带 `latest` 标签 |
| `v0.1.0-rc.1` | 预发布版：Release 标记为 Pre-release，离线包不带 `latest` 标签 |

- 版本号只以 git 标签为准。`pyproject.toml` 和 `frontend/package.json` 里的 `version` 不参与发布，不需要跟着改。
- 不符合格式的标签发不出来：Release 工作流的第一步 `Validate version tag` 会直接失败。
- 标签打在 `main` 的提交上。发布后不移动、不复用同一个标签，这样每个版本都能原样取回。

## 发版步骤

```bash
# 1. 改动已经通过 PR 合入 main，CI 通过
# 2. 在 main 的目标提交上打标签并推送
git fetch origin
git tag -a v0.1.0-rc.1 -m "v0.1.0-rc.1" origin/main
git push origin v0.1.0-rc.1
```

推送后 Release 工作流依次执行：

1. 校验版本号。
2. 运行 CI（与 PR 上相同的三项检查）。
3. 构建镜像并导出离线包。
4. 创建 GitHub Release，附上 `openagent-audit-<版本号>.tar.gz` 和它的 `.sha256` 文件。

任何一步失败都不会创建 Release。

## 用离线包部署

```bash
sha256sum -c openagent-audit-0.1.0-rc.1.tar.gz.sha256
sudo docker load -i openagent-audit-0.1.0-rc.1.tar.gz

# 预发布版不带 latest，而 compose 文件引用的是 openagent-audit:latest，所以要补上这个标签。
# 正式版的离线包已经带有 latest，这一步可以省略。
sudo docker tag openagent-audit:0.1.0-rc.1 openagent-audit:latest

sudo docker compose --env-file .env up -d --no-build audit-api masking-gateway
```

回滚就是把旧版本的离线包重新 `docker load`，再执行同样的 `up -d --no-build`。

## 演练

不创建标签也能验证流水线：在 Actions 页面手动运行 Release，或执行
`gh workflow run release.yml`。它会校验、运行 CI、构建并导出离线包到工作流产物，不会创建 Release。

## 与 OpenAgent 配套发版

`tests/test_openagent_contract.py` 锁定了 OpenAgent 发出的 span 属性名。OpenAgent 改动这些属性名时，
两边必须一起发版，并在 Release 说明里写明配套的版本。建议两个仓库使用相同的主版本号和次版本号。
