---
id: 1331
title: 信息侦查
date: 2026-01-12
tags: [工具实战, 信息收集, 2026]
status: published
author: K4
cover: null
---

好的红队在于前期的信息侦查，区别与普通的渗透测试信息收集一样，侦查在于对信息的提炼，提取出来有价值的东西，例如在野漏洞，以及特殊时间前后目标所在的网站有所变化。快速，隐蔽，准确三大特点都需要满足。对于工具要及时更新以及扩大及丰富自己的漏洞库，对于市面上的新揭露出的cve进行监控。


## 资产收集

```
情报泄露 -->github，互联网，社交平台
subfinder -->网络引擎的信息源
subdomainburte -->爆破的方式搜集
https://phpinfo.me/domain/ --> 在线子域名爆破
host -->域名与IP的解析
ip.sh -->IP地址的所在地判断
ipcalc -->地址段的计算
fping
-->批量通过ping的方式进行存活探测
masscan -->端口扫描
nmap-->服务探测
naabu-->端口扫描（备选）
whatweb
Allin
Ehole
nuclei
xpoc
AWVS
goby
nessus
EXP：如shiro类验证工具
漏洞利用工具：sqlmap；msf；weblogicscan；wpscan
hydra--》 密码破解
burpsuite -->逻辑漏洞、web_login
```

fofa信息搜集

```sh
【查询语句】请输入查询语句：title="后台"&&body="棋牌"
【数据数量】请输入查询数据量(默认100条数据)[可选项]：20
【提示】你的信息如下:
    [1]FOFA_EMAIL:  [2]FOFA_KEY:  [3]Query:title="hello"  [4]size:20

【请求URL】https://fofa.info/api/v1/search/all?email=&key=&qbase64=aGVsbG8==&size=20&full=True

【提示】ip收集完成，生成文件：ip.txt，ip_http.txt

```

钟馗之眼搜集

```sh
#帮助文档
https://github.com/knownsec/ZoomEye-python/blob/master/docs/README_CN.md
##常见用法
# 安装
pip3 install git+https://github.com/knownsec/ZoomEye-python.git
#初始token
zoomeye init -apikey "01234567-acbd-00000-1111-22222222222"
#查看额度
zoomeye info
#查询数据
zoomeye search "telnet" -num 1 > tmp.txt
 cat tmp.txt | awk '{print$1}' | grep -Ev "ip:port|total:" > 1.txt
```



## 漏洞扫描

```
nuclei -i 目标文件
xpoc -l
goby
xary
```

### xpoc

```
./xpoc_linux_amd64 upgrade升级到最新版本
./xpoc_linux_amd64 pull下载及更新插件
./xpoc_linux_amd64 -t https://example.com
./xpoc_linux_amd64 -i targets.txt
./xpoc_linux_amd64 -t https://example.com -o result.html
```

### nuclei

在GitHub中搜索“nuclei templates”，下载多个项目的内容去重即可。使用-t参数即可制定templates

```
nuclei -u https://example.com -severity critical,high
nuclei -u http://172.16.0.100 -t dvwa-test1.yaml
```

## 工具怪

实际的红队场景中，最快乐的事项莫过于一顿扫描以后，发现了某种漏洞。
然后点开某个工具，复制粘贴下班：）
我们将这种大量工具储备的人一般称作"工具怪"
Windows11 Penetration Suite Toolkit
项目地址：https://github.com/arch3rPro/Pentest-Windows

```
本环境旨在提供一个开箱即用的windows渗透测试环境；
本项目欢迎转载，转载时请注明原作者和原文链接:https://github.com/arch3rPro/Pentest-
Windows
建议运行环境：【vmware：17.0 】 /【运行内存：8G】 /【固态硬盘：100G】
Windows11 Penetration Suite Toolkit v2.2 (WSL) 【推荐】
下载链接：https://www.123pan.com/s/q59KVv-T4Qpd.html 提取码:wpst
文件大小：8.55GB，解压后：23.2GB
SHA256：7305DBFFF38EAAD59373C8232EB417F6E996A5E80F379D22688BAC0E7C8CA6A9
Windows11 Penetration Suite Toolkit v2.2 (NoWSL) 【无WSL】
下载链接：https://www.123pan.com/s/q59KVv-tvQpd.html 提取码:wpst
文件大小：7.13 GB，解压后：17.6GB
SHA256：D05F8366E1054911AAE885A61D2621786B74CC6050F55A66B90CE4EDD38CFD98
Windows11_22H2_22621.1776-pure 精简系统【无工具】
下载链接：https://www.123pan.com/s/q59KVv-LVApd.html 提取码:7jdE
文件大小：2.80 GB，解压后：5.11GB
SHA256：49a829ed7b7bbf1f7f99d7d7e0e04bfb3c91a0092f479e26e99f91cd2ca8c48cONE-FOX集成工具箱
项目地址：https://www.one-fox.cn/
```

近年国内exp的工具集合包
整合思路

```
1.想法子让系统启动起来（可转换成virtualbox或者安装VMware）
3.启动Windows11
4.安装ONE-FOX集成工具箱
```

二 近年漏洞
假设我们什么也不知道的情况下，对目标主机进行端口


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
