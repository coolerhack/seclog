---
id: 1337
title: web服务安全加固（apache中间件加固）
date: 2025-04-16
tags: [检测运营, Apache加固, 2026]
status: published
author: K4
cover: null
---

对于使用Apache中间件的网站，Ubuntu和Debian系统可以通过修改/etc/apache2目录下的apache2.conf配置文件

将Options Indexes FollowSymLinks修改为Options FollowSymLinks

如果是centos系统的话，就是修改/etc/httpd/conf目录下的httpd.conf配置文件

## 修复遍历问题


修改成功之后可以修复目录遍历安全问题。

可以通过在httpd.conf文件最后添加如下两行来隐藏apache的版本信息

```plain
ServerSignature Off
ServerTokens Prod
```

这样就可以避免报错导致的版本信息泄露


可以在配置文件中，最后添加

ErrorDocument 404 /404.html


可以在网站404时跳转到404.html

我们可以在/var/www/html下新建一个404.html文件，这样当对方访问到404时就会跳转过去


## 禁用不必要的方法

我们平时在信息搜集中，可以通过不通的请求方式去访问

只要网站开启了WebDAV模块，支持OPTIONS、GET、POST、DELETE、MOVE等多种请求方式

攻击者可利用拓展的请求方式，对目标进行网站进行文件上传、文件删除、文件修改等

```plain
curl -v -X OPTIONS http://www.wangehacker.cn
```


可对目标直接进行上传操作，尝试木马文件上传

```plain
curl -v -X PUT -T "404.html" http://www.wangehacker.cn
```


为了方式攻击者对网站进行这种不安全操作，可以在配置文件中禁用webdav模块

**将Dav On改为Dav off，或者直接删除Dav这条语句，然后重启apache之后，就可以防止这种探测**

##  禁用apache文件后缀解析漏洞

apache在解析文件时支持多个文件后缀解析功能，比如info.php.png，此时文件最后往前一次进行判断，遇到不能识别的文件后缀，就会一次向前进行识别，这个时候就会造成文件解析安全问题

当网站存在文件上传，没有禁用此功能，允许上传png即存在文件上传漏洞，想要修复该问题，可以通过修改配置文件进行禁止

apache拥有一个详尽的日志记录功能。标准的apache日志中包含4种访问类型：错误日志、访问日志、传输日志和cookie日志


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
