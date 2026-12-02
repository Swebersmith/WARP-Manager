# 远程安全访问指南（SSH 隧道 / 1Panel / OpenResty / Nginx）

WARP Manager 默认仅监听 `127.0.0.1:18080`，请勿直接将其暴露在公网 HTTP 上。

## 1. SSH 端口转发（推荐，无需域名）

```bash
ssh -N -L 18080:127.0.0.1:18080 root@你的VPS_IP
```

在本地浏览器打开 `http://127.0.0.1:18080` 即可安全访问。

## 2. 1Panel / OpenResty HTTPS 反向代理

1. 在 1Panel 中进入 **网站 → 创建网站 → 反向代理**。
2. 主域名填写你的管理子域名（例如 `warp.example.com`），代理地址填写 `http://127.0.0.1:18080`。
3. 在网站设置中申请并开启 **HTTPS（Let's Encrypt）**，建议开启「强制 HTTPS」。
4. 确认反代配置包含标准转发头（面板会自动识别 `X-Forwarded-Proto: https` 并启用 Cookie 的 `Secure` 属性）：

```nginx
location / {
    proxy_pass http://127.0.0.1:18080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 90s;
}
```

5. 可选：在 Nginx/OpenResty 中叠加 IP 白名单或 Basic Auth 进一步缩小暴露面。

## 3. 原生 Nginx 示例

```nginx
server {
    listen 443 ssl http2;
    server_name warp.example.com;

    ssl_certificate     /etc/letsencrypt/live/warp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/warp.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 90s;
    }
}
```
