---
id: 1336
title: Nginx 中间件安全加固指南
date: 2026-01-12
tags: [检测运营, Nginx加固, 2026]
status: published
author: K4
cover: null
---

 Nginx 是轻量级高性能 Web 服务器，但默认配置下存在几个经典风险：**目录遍历、版本信息泄露、PATHINFO 解析漏洞**。本文逐项给出成因与修复配置，所有命令可直接落地。

> 本文为防御/运维导向，所有操作仅限你有权管理的系统。

## 0x01 配置文件位置

```bash
# Ubuntu / Debian
/etc/nginx/nginx.conf
/etc/nginx/sites-available/

# CentOS / RHEL
/usr/local/nginx/conf/nginx.conf
/etc/nginx/conf.d/

# 检查配置语法（每次改完必做）
nginx -t

# 重载配置
systemctl reload nginx
```

## 0x02 目录遍历漏洞修复

**成因**：`autoindex on` 会让 Nginx 在找不到 index 文件时列出目录内容，泄露站点结构。

**修复**：
```nginx
server {
    autoindex off;    # 关闭目录列表
}
```
原文提到的 `sutoindex on` 是笔误，正确是 `autoindex`。

验证：
```bash
curl -s https://your-site/some-dir/ | grep -i 'index of'
# 无输出说明已关闭
```

## 0x03 版本信息泄露修复

**成因**：默认 `server_tokens on` 会在错误页和响应头里暴露 Nginx 版本，攻击者可据此匹配已知漏洞。

**修复**：
```nginx
http {
    server_tokens off;    # 隐藏版本号
}
```

进阶定制（需重新编译）：
```nginx
# 在 http 块
server_tokens off;
```

验证：
```bash
curl -sI https://your-site/ | grep -i server
# 应只显示 "Server: nginx"，无版本号
```

同时修改自定义错误页，避免默认页面泄露路径：
```nginx
error_page 404 /404.html;
error_page 500 502 503 504 /50x.html;
```

## 0x04 PATHINFO 解析漏洞修复

**成因**：这是最经典的配置漏洞。当请求 `/images/test.jpg/x.php` 时，如果 `cgi.fix_pathinfo=1` 且 `security.limit_extensions` 为空，FastCGI 会向上层找文件，把 `test.jpg` 当 PHP 执行——图片马即可 getshell。

**修复（两层）**：

**① PHP 配置**（`php.ini`）：
```ini
cgi.fix_pathinfo = 0
```

**② PHP-FPM 配置**（`/etc/php-fpm.d/www.conf` 或 `fpm/pool.d/www.conf`）：
```ini
security.limit_extensions = .php
```
只允许解析 `.php`，拒绝其它扩展名。

**③ Nginx 层拦截**（双保险）：
```nginx
location ~ \.php$ {
    # 只匹配以 .php 结尾的请求
    fastcgi_pass 127.0.0.1:9000;
    fastcgi_index index.php;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
}

# 禁止上传目录执行 PHP
location ^~ /uploads/ {
    location ~ \.php$ { deny all; }
}
```

验证：
```bash
# 上传一张含 PHP 代码的 jpg 到 uploads，然后请求
curl -s 'https://your-site/uploads/test.jpg/x.php'
# 应返回 403 或 404，而不是执行代码
```

## 0x05 其它加固项

**限制请求方法**：
```nginx
if ($request_method !~ ^(GET|HEAD|POST)$ ) {
    return 405;
}
```

**安全响应头**：
```nginx
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Content-Security-Policy "default-src 'self'" always;
```

**隐藏上传目录的脚本执行**（见上面）。

**限制客户端请求体大小**：
```nginx
client_max_body_size 10m;   # 防大文件 DoS
```

## 0x06 检测与自查脚本

```bash
#!/bin/bash
echo "=== autoindex 检查 ==="
grep -r 'autoindex on' /etc/nginx/ && echo "⚠️ 发现目录遍历风险"

echo "=== server_tokens 检查 ==="
grep -r 'server_tokens' /etc/nginx/ || echo "⚠️ 未显式关闭版本泄露"

echo "=== response header ==="
curl -sI https://your-site/ | grep -iE 'server|x-frame|x-content'

echo "=== PATHINFO 测试 ==="
curl -s -o /dev/null -w '%{http_code}\n' 'https://your-site/uploads/test.jpg/x.php'
```

## 0x07 常见坑

1. **改完没 `nginx -t`**：语法错误导致 reload 失败，服务中断
2. **只改一处**：PATHINFO 要 PHP + FPM + Nginx 三层都改
3. **include 文件覆盖**：sites-enabled 里的配置可能覆盖 nginx.conf 的设置
4. **容器化部署**：配置在镜像里，重建容器后丢失，要写进 Dockerfile/ConfigMap
5. **CDN 缓存旧响应头**：改完要刷新 CDN 缓存才生效

## 0x08 小结

Nginx 加固三板斧：**关目录列表（autoindex off）→ 藏版本（server_tokens off）→ 堵解析漏洞（fix_pathinfo=0 + limit_extensions=.php）**。这三项配置能挡掉大部分针对中间件的经典攻击。改完必做 `nginx -t` 验证语法。

## 0x09 参考

- Nginx 官方安全加固：https://nginx.org/en/docs/
- OWASP 中间件加固指南：https://owasp.org/www-project-web-security-testing-guide/

> 本文用于中间件安全加固实践。所有操作请在你有权管理的系统上进行。
