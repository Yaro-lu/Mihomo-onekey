# SQLite WAL 一致性备份与恢复演练

## 一、为什么不能直接复制 `x-ui.db`

3x-ui 的 SQLite 数据库默认运行在 **WAL（Write-Ahead Logging）模式**下，大量近期写入可能停留在 `x-ui.db-wal` 中尚未 checkpoint 到主库文件。直接 `cp /etc/x-ui/x-ui.db` 会导致丢失最新事务，甚至产生损坏的数据库副本。

本仓库内置的 `/usr/local/sbin/vpn-backup`（每日 03:30 UTC 通过 `vpn-backup.timer` 运行）统一采用 Python 标准库的 **`sqlite3.Connection.backup()`**（调用 SQLite 官方在线备份 API），并在打包前执行 `PRAGMA integrity_check`，同时生成 `.sha256` 校验文件，默认保留最近 7 份。

---

## 二、拉取异机副本与加密建议

```bash
# 触发远端即时备份、拉回本地 out/backups/ 并自动校验 SHA256
python remote.py backup --target <ssh-alias> --output out/backups
```

建议将本地备份再使用 `age` 或密码管理器安全归档到异机/云端加密目录：
```bash
age -p -o out/backups/node-backup.tar.gz.age out/backups/<backup-file>.tar.gz
```
> 注意：`out/` 目录已在 `.gitignore` 中排除，切勿手动强制提交到 GitHub。

---

## 三、定期离线恢复演练（无侵入）

在不影响线上服务的前提下，随时校验任意备份归档的完整性：

```bash
python remote.py restore-drill --archive out/backups/<backup-file>.tar.gz
```

该命令会：
1. 核对 `.sha256` 校验和；
2. 解压至临时目录；
3. 以只读方式打开 `x-ui.db` 执行 `PRAGMA integrity_check` 并统计 `inbounds` / `settings` 表条目数；
4. 退出后自动清理临时目录。

---

## 四、紧急整库还原步骤

若误操作或迁移新机需要还原：

```bash
# 1. 上传备份包与校验文件并验证 SHA256
sha256sum -c <backup-file>.tar.gz.sha256

# 2. 停掉 x-ui，移除旧的 db / wal / shm 文件后恢复
systemctl stop x-ui
mkdir -p /tmp/xui-restore && tar -xzf <backup-file>.tar.gz -C /tmp/xui-restore
rm -f /etc/x-ui/x-ui.db /etc/x-ui/x-ui.db-wal /etc/x-ui/x-ui.db-shm
install -m 600 /tmp/xui-restore/x-ui.db /etc/x-ui/x-ui.db
rm -rf /tmp/xui-restore

# 3. 启动并验收
systemctl start x-ui
```
然后在本地执行 `python remote.py verify --target <ssh-alias>` 确认服务恢复正常。
