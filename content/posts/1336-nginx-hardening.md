---
id: 1336
title: web服务安全加固（Nginx中间件加固）
date: 2026-01-12
tags: [检测运营, Nginx加固, 2026]
status: published
author: K4
cover: null
---

Nginx'是一款轻量级的web服务器，具有占内存小，并发能力强等特点

Nginx作为中间件的时候，配置不正常可能引发解析漏洞、目录遍历漏洞、缓冲区溢出等。

# 遍历目录漏洞修复

Ubuntu和Debain系统通过修改/etc/nginx目录下的nginx.conf文件，centos系统可以修改/usr/local/nginx/conf目录下的nginx.conf配置文件，将sutoindex on改为autoindex off即可修复遍历目录的问题。



# 中间件版本信息泄露修复

可以将配置文件种的server_tokens on修改为server_tokens off即可实现报错之后隐藏敏感信息的问题



# 解析漏洞修复

        Nginx中，当php遇到文件路径in.jpg/x.php的时候，如果配置文件中设置问题，同时fpm/pool.d/www/conf中的security.limit_extensions参数配置为空的时候，fastcgi会将png、jpg等文件当作php执行。会先尝试读取是不是存在x.php这个文件，如果不存在，就会向上一层目录解析，但是是作为php进行解析，这个时候，jpg的文件就会被当作php进行解析。

        修复此漏洞，需要到配置文件中，将cgi.fix_pathinfo参数设置为0，如果参数是1则按存在路径修复功能，会在当前路径不可用的情况下，采用上层路径。

        security.limit_extensions参数后面添加.php仅允许php文件解析


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
