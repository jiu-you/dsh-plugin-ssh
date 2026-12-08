# dsh-plugin-jiu-ssh

适用于 DeepSeek Harness Web `0.2.2-rc.5`。从「设置 → SSH 服务器」添加目标、核对主机指纹并测试密码或未加密私钥认证。AI 只可调用 `jiu_ssh_list_aliases` 和 `jiu_ssh_disk`，不提供任意命令或文件访问。

## 安装

```sh
dsh plugin --profile web add 'https://github.com/jiu-you/dsh-plugin-ssh/releases/download/v0.1.0/dsh-plugin-jiu-ssh-0.1.0.tgz'
```

同时需要独立凭据服务。确认 Web profile 的 `dsh.profile.bundles` 包含插件名；仅安装包不会自动配置系统服务或反代。

## 凭据服务（Linux、Node 24.9+）

把插件及其依赖安装在 root 管理、DSH 及 broker 用户不可修改的目录。以独立非 root 用户运行 `node /path/to/package/broker.mjs`。独立用户须属于 Nginx 管理通道组和 DSH 探针组，二者组 ID 不同；DSH 只能加入探针组。下列三个目录必须由 broker 用户拥有，数据目录模式 `0700`，两个 socket 目录可用 `0755`；socket 会被 broker 设置为 `0660`。使用 systemd 定义 `/run` 目录，确保重启后重新创建。

```ini
DSH_JIU_SSH_STORE=/var/lib/dsh-jiu-ssh/servers.json
DSH_JIU_SSH_ADMIN_SOCKET=/run/dsh-jiu-ssh-admin/admin.sock
DSH_JIU_SSH_MODEL_SOCKET=/run/dsh-jiu-ssh/probe.sock
DSH_JIU_SSH_ADMIN_ORIGINS=https://dsh.example.com:62443
DSH_JIU_SSH_ADMIN_GID=<nginx-group-id>
DSH_JIU_SSH_MODEL_GID=<probe-group-id>
```

在运营者使用的 DSH HTTPS 虚拟主机上添加如下 location。认证文件路径以实际部署为准。不要代理模型 socket，不要记录请求体或将管理路由设为匿名访问。

```nginx
location ^~ /jiu-ssh-admin/ {
    auth_basic "DSH Web";
    auth_basic_user_file /etc/nginx/dsh-web.htpasswd;
    client_max_body_size 40k;
    proxy_set_header Authorization "";
    proxy_set_header Cookie "";
    proxy_set_header Host $http_host;
    proxy_set_header Origin $http_origin;
    proxy_pass http://unix:/run/dsh-jiu-ssh-admin/admin.sock:/;
}
```

不要硬编码伪造的 `Origin`。以实际 DSH 用户确认不能读取凭据文件或连接管理 socket，再从设置页测试一个授权目标，并在 AI 会话中验证只返回别名和数字。正式凭据不得放在 GitHub、聊天或工作区。凭据落盘靠 OS 权限保护，**不是加密存储**；同源网页插件必须可信，恶意同源代码可能截取正在录入的内容。

## 开发与发布

```sh
npm ci --ignore-scripts
npm test
npm run build
npm pack --ignore-scripts
```

CI 使用版本匹配的 `v*` 标签发布 npm tarball 和 SHA256 校验文件。测试覆盖真实回环 SSH、socket 与凭据隔离，以及 DSH Settings 注册契约。
