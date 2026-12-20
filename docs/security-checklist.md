# 安全自查清单（每季度一次，留记录）

对象：云服务器（certain-goose-1）、运营同步服务 ai.opcgrow.org、
个人实例 diehao.opcgrow.org、GitHub 仓库与 Actions。

## 依赖与代码
- [ ] `cargo audit`（sync-server + src-tauri）无 high/critical 未处理项
- [ ] `npm audit` 前端依赖无 high 未处理项
- [ ] GitHub Dependabot / secret scanning 告警清零
- [ ] 仓库无密钥文件：签名 keystore、.env、admin token 不进 git
      （`git log --all --full-history -- "*keystore*" "*.env*"` 抽查）
- [ ] Actions workflow 权限最小化，第三方 action 固定版本

## 服务器与网络
- [ ] SSH 仅密钥登录（PasswordAuthentication no），root 登录策略复核
- [ ] 防火墙仅开放 80/443（+ Tailscale），数据库/内部端口不对公网
- [ ] 系统与 Docker 镜像安全更新已应用，重启窗口已安排
- [ ] TLS 证书有效期 > 30 天，自动续期正常
- [ ] nginx 限流配置在位（/v1/auth/*、/admin），日志 30 天轮转

## 账号与密钥
- [ ] 管理员密码为强密码且与初始令牌不同（后台已改密）
- [ ] Epay 密钥加密存储（P0），商户后台密钥无异常调用
- [ ] GitHub 账号双因素开启，deploy key 权限最小
- [ ] 安卓签名 keystore 备份在服务器外另有一份加密副本

## 数据与备份
- [ ] 备份加密（P0）、保留份数与自动清理正常，抽查可恢复
- [ ] DB 文件权限 600、数据目录 700
- [ ] 180 天清理在跑（feedback/notify_raw/不活跃设备，P2）：
      查服务日志 retention cleanup 记录
- [ ] 管理员审计日志有记录且无异常操作（后台「审计日志」Tab）

## 合规可见面
- [ ] 隐私政策页与实际收集范围一致（P1）
- [ ] 注册同意勾选与同意记录正常（P1）
- [ ] 账号注销可彻底删除数据（含 blobs 文件）（P1）
- [ ] 站内公告通道可用（后台填公告 → 落地页横幅出现）（P2）
- [ ] 应急预案联系人/模板为最新（docs/privacy-incident-response.md）

## 记录
| 日期 | 执行人 | 发现问题 | 处理结果 |
|---|---|---|---|
|  |  |  |  |
