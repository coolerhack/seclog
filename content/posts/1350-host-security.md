---
id: 1350
title: 主机安全
date: 2025-04-16
tags: [检测运营, 主机安全, 2026]
status: published
author: K4
cover: null
---

## 一 ossec

OSSEC是一款开源的多平台的入侵检测系统，可以运行于Windows, Linux, OpenBSD/FreeBSD, 以及 MacOS等操作系统中。包括了日志分析，全面检测，root-kit检测。作为一款HIDS，OSSEC应该被安装 在一台实施监控的系统中。另外有时候不需要安装完全版本的OSSEC，如果有多台电脑都安装了 OSSEC，那么就可以采用客户端/服务器模式来运行。客户机通过客户端程序将数据发回到服务器端进行 分析。在一台电脑上对多个系统进行监控对于企业或者家庭用户来说都是相当经济实用的。 主要功能有日志分析、完整性检查、rootkit检测、基于时间的警报和主动响应。除了具有入侵检测系统 功能外，它还一般被用在SEM/SIM（安全事件管理（SEM： Security Event Management）/安全信息 管理（SIM：SecurityInformation Management））解决方案中。因其强大的日志分析引擎，ISP （Internet service provider）（网络服务提供商）、大学和数据中心用其监控和分析他们的防火墙、入 侵检测系统、网页服务和验证等产生的日志。 官网地址：http://www.ossec.net/


### 1 安装ossec 

#### 1.1 安装ossec server

安装ossec所需依赖关系：

```
yum -y install zlib-devel pcre2-devel make gcc sqlite-devel openssl-devel libevent-devel systemd-devel tar
```

随后将tar包上传至服务器后，解压缩与安装即可。

```
tar -zxvf ossec-hids-*.tar.gz (or gunzip -d; tar -xvf)
cd ossec-hids-*
./install.sh
```


随后依照向导输入相应的内容即可：



#### 1.2 安装ossec agent(linux)

安装ossec所需依赖关系：

```
yum -y install zlib-devel pcre2-devel make gcc sqlite-devel openssl-devel libevent-devel systemd-devel tar
```

随后将tar包上传至服务器后，解压缩与安装即可。

```
tar -zxvf ossec-hids-*.tar.gz (or gunzip -d; tar -xvf)
cd ossec-hids-*
./install.sh
```

随后依照向导输入相应的内容即可：


#### 1.3 安装ossec agent(windows)

会点下一步就行......


#### 1.4 整合server与agent

启动相应的服务--server端

```
/var/ossec/bin/ossec-control start
```


通过如下的指令启动添加客户端向导：

```
/var/ossec/bin/manage_agents
```


获取到key


**配置Linux agent端**

随后使用如下指令启动添加key向导：

```
/var/ossec/bin/ossec-control start
touch /var/ossec/queue/rids/sender    -->一个可能会出现的报错
/var/ossec/bin/manage_agents
```


**配置windows agent端**

在ossec的界面中填入server地址与key。保存后会提示相应的信息。


随后在manage中选择启动ossec.


#### 1.5 ossec的日志

安装完成后，ossec的日志警报存放于/var/ossec/logs/alerts，在两台客户机上分别制作登陆错误的场景后，可查看到相应的日志内容


#### 1.6 其他内容

ossec的配置文件

```
/var/ossec/etc/ossec.conf
/var/ossec/rules/*
```

ossec的web-ui

```
https://github.com/ossec/ossec-wui/releases
```

## 二 Lynis

Lynis是Unix/Linux等操作系统的一款安全审计工具，它可以发现基于Linux系统中的恶意软件和安全漏洞。Lynis是免费开源的服务器审计工具，一旦审计完成，我们可以审查结果、警告和建议，然后我们可以根据它实现我们的安全策略。它将显示一个报告，该报告可以被分成几个部分。

通常我们在Linux服务器上运行很多东西，比如网络服务、数据库服务、电子邮件服务、FTP服务等等。通过在所有Linux机器上进行自动的安全审计和渗透测试，Lynis可以简化管理员的工作。

主要目的用于安全审计、ISO27001、PCI-DSS等合规性、漏扫

### 2.1 lynis安装

下载地址：

```
https://cisofy.com/downloads/lynis/
https://github.com/CISOfy/lynis
```


```
scp lynis-3.0.9.tar.gz root@172.16.2.126:/opt

tar -zxvf lynis-3.0.9.tar.gz
```


### 2.2 运行lynis审计系统

```
cd lynis && ./lynis audit system
```


### 2.3报告解析



## 三 主机完整性检测

### 3.1 AIDE介绍

IDE(Advanced Intrusion Detection Environment,高级入侵检测环境)是个入侵检测工具，主要用途是检查文档的完整性。能够使用下列算法： sha1、 md5、 rmd160、 tiger，以密文形式建立每个文件的校验码或散列号.

当一个入侵者进入了你的系统并且种植了木马，通常会想法来隐蔽这个木马（除了木马自身的一些隐蔽特性外，他会尽量给你检查系统的过程设置障碍），通常入侵者会修改一些文件，比如管理员通常用ps -aux来查看系统进程，那么入侵者很可能用自己经过修改的ps程序来替换掉你系统上的ps程序，以使用ps命令查不到正在运行的木马程序。如果入侵者发现管理员正在运行crontab作业，也有可能替换掉crontab程序等等。所以由此可以看出对于系统文件或是关键文件的检查是很必要的。目前就系统完整性检查的工具用的比较多的有两款： Tripwire和AIDE，前者是一款商业软件，后者是一款免费的但功能也很强大的工具。

#### yum源安装aide

```
yum install aide
```


#### 编译安装

下载安装包

https://github.com/aide/aide/

监控的文件属性：权限、索引节点、用户、组、文件大小，mtime，atime，ctime，链接和不断增长的大小。

gzip 数据库压缩，如果编译了 zlib 支持。

```
tar -zxvf aide-0.18.3.tar.gz
```

安装依赖

https://aide.github.io/doc/

```
yum install zlib-devel pcre2-devel make gcc flex bison
```

安装mhash

https://sourceforge.net/projects/mhash/files/mhash/0.9.9.9/

```
tar -zxvf mhash-0.9.9.9.tar.gz

cd mhash-0.9.9.9

./configure

make

make install
```

安装aide

```
cd aide-0.18.3/
./configure    # 这里报错无 mhash
make
make install
```

#### AIDE使用

```
aide --init 初始化数据库(过程非常慢)

aide --update #更新数据库(合法修改数据后)
```


检测目录是否被改动(过程非常慢) 

```
cd /var/lib/aide/

cp aide.db.new.gz aide.db.new.gz.bak

mv aide.db.new.gz aide.db.gz 

aide --check
```


检测添加用户，添加用户过后，可以发现有明显的变化


### 3.2 Tripwire

Tripwire是目前最为著名的unix下文件系统完整性检查的软件工具，这一软件采用的技术核心就是对每个要监控的文件产生一个数字签名，保留下来。当文件现在的数字签名与保留的数字签名不一致时，那么现在这个文件必定被改动过了。

当Tripwire运行在数据库生成模式时，会根据管理员设置的一个配置文件对指定要监控的文件进行读取，对每个文件生成相应数字签名，并将这些结果保存在自己的数据库中，在缺省状态下，MD5和SNCFRN(Xerox的安全哈希函数)加密手段被结合用来生成文件的数字签名。除此以外，管理员还可使用 MD4，CRC32，SHA等哈希函数，但实际上，使用上述两种哈希函数的可靠性已相当高了，而且结合MD5和sncfrn两种算法(尤其是 sncfrn)对系统资源的耗费已较大，所以在使用时可根据文件的重要性做取舍。当怀疑系统被入侵时，可由Tripwire根据先前生成的，数据库文件来做一次数字签名的对照，如果文件被替换，则与Tripwire数据库内相应数字签名不匹配，这时Tripwire会报告相应文件被更动，管理员就明白系统不"干净"了。

最新版本演进到企业版的Tripwire套件集。

#### 安装

开源版停留在2.4.3.7：https://github.com/Tripwire/tripwire-open-source

```
yum -y install epel-release && yum -y install tripwire
```


#### site key与local key

```
tripwire-setup-keyfiles
```

证书签名功能：默认情况下对 Tripwire 策略、配置和数据库文件进行签名，并且报告文件也可能进行签名。 站点密钥用于对配置和策略文件进行签名，而数据库和报表则使用本地密钥进行签名。 这里的想法是，多台计算机可以共享站点密钥，但每台计算机都有自己的本地密钥。 然后，可以创建一次策略和配置文件，并将其分发到这些计算机上。

两个key实验密码都设置成：123456


```
tripwire --help all
```



#### 配置文件与策略

Tripwire的配置文件和策略目录在/etc/tripwire，分别对应它们的密文版和明文版。明文版用于人类可读与修改，密文版用于工具，使其生效。使用key将明文变成密文。


初始化数据库

```
tripwire --init
```

因为策略文件中所编写的规则对应的文件，我们的系统可能没有。可以使用#注释掉

```
sh -c "tripwire --check | grep Filename > no-directory.txt"

for f in $(grep "Filename:" no-directory.txt | cut -f2 -d:); do
sed -i "s|\($f\) |#\\1|g" /etc/tripwire/twpol.txt
done
```

用本地key将策略写入到密文版本中，让其生效。


重新生成tripwire数据库

```
tripwire --init
```


#### 主机完整性检测

useradd tq tripwire --check


## 四 openscap

OpenSCAP是一组维护系统安全的管理工具，可执行诸如自动检查补丁更新、检查系统安全性配置和系统入侵侦测等功能。 OpenSCAP 项目的目的是为了提供一个开放源码的框架，以让开源社群能够整合安全内容自动协议(SCAP) 标准的能力。OpenSCAP 的目标是提供一个简单、易于使用的界面，以成为社群中安全内容自动协议的框架。安全内容自动协议是一种由社群概念而起的融合性彼此协调规范，它会因社群的参与而更为强壮，因为安全自动化社群确保了尽可能含盖各领域的使用案例，且纳入在规范中。

官网地址：

```
https://www.open-scap.org/
https://copr.fedorainfracloud.org/coprs/openscapmaint/openscap-latest/
https://static.open-scap.org/
```

penSCAP规则描述：

```
美国国防部的安全技术实施指南（STIGs）明确了政府计算机必须如何配置和管理。
美国政府配置基线（UGCB）为遍布联邦机构广泛部署的IT产品创建安全配置基线。UGCB是一个联邦政府范围的倡议，为机构提供指导，以改进和维护一个主要侧重于安全的有效配置设置。
支付卡行业数据安全标准（PCI DSS）必须遵循任何处理信用卡信息和支付的人。这是一个专有的信息安全标准的组织，处理品牌信用卡从主要的卡方案。
NIST SCAP内容在国家脆弱性数据库的国家检查表程序库中为广泛的产品提供了公开的安全策略
```

https://static.open-scap.org/openscap-1.3/oscap_user_manual.html

SCAP 安全指南项目为我们提供 SCAP 内容：http://www.open-scap.org/security-policies/scap-security-guide/

它提供以 SCAP 文档形式编写的安全策略，涵盖安全合规性的许多领域，并实施由权威机构（即 PCI DSS、STIG 和 USGCB）推荐的安全指南。

```
https://github.com/ComplianceAsCode/content
```


### 安装

要执行本地系统的配置或漏洞扫描，必须满足以下条件：

1.选择一个工具，oscap (命令行) 或者 SCAP workbench (图形化)

2.SCAP 内容（SCAP 源数据流、XCCDF、OVAL……）

命令行工具：

```
dnf install openscap-scanner
```

我们选择图形化工具与SCAP的安全指南内容

```
yum install scap-workbench scap-security-guide
```


SCAP 内容将安装在 /usr/share/xml/scap/ssg/content/ 目录中。

### 使用

终端输入 scap-workbench 命令打开客户端,选择系统 centos8 安全内容


选策略规则，扫描本地机器，获取远程资源，修复


一直等它出现：保存结果，生成修复措施，显示报告


远程主机仍需要安装openSCAP，后续还是使用同本地扫描:)


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
