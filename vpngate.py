#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测与优选入口流水线（模板仓库）。

流程:
  1. 多源合并抓取 VPN Gate 原始节点（官方 API + 活跃 GitHub 镜像合并，扩大候选池）
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口）
  3. (host, port) + (ip, port) 双重去重 → 按 Ping/Score 预排序 → 按上限截断（保护 Worker 免费额度）
  4. 并发调用检测 Worker（仅对瞬态超时重试，遇 HTTP 429 自动熔断）
  5. 合并静态多端口三网优选域名与优选 API 端点，并发执行真 Cloudflare 探活（不消耗 Worker 额度）
  6. 住宅与低延迟出口分配多条不同主机的活跃优选入口轮换，生成 public/data.json + index.html + nodes.txt

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

# Cloudflare Workers 免费版每日请求额度（仅用于日志占比提示）
CF_FREE_DAILY_REQUESTS = 100_000

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_VPNGATE_EXTRA_MIRRORS = (
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
)
DEFAULT_OPTIMAL_API = ""

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 20 个三网优选域名（443）+ 10 个高稳 8443 端口变体；运行前由 Runner 直接做真 CF 探活过滤（零 Worker 额度）
DEFAULT_EDGE_HOSTS = [
    # 443 优选域名（20 个三网优化核心池）
   cf.vvhan.com:443#DE 联通优选[cf.vvhan.com 163ms]
cnllm.com:443#DE 联通优选[cnllm.com 163ms]
www.ntu.edu.sg:443#US 联通优选[www.ntu.edu.sg 170ms]
www.loc.gov:443#US 联通优选[www.loc.gov 171ms]
w3.org:443#US 联通优选[w3.org 172ms]
serviceshub.samsclub.com:443#US 联通优选[serviceshub.samsclub.com 172ms]
www.leics.police.uk:443#US 联通优选[www.leics.police.uk 176ms]
guide.for.edu.sg:443#US 联通优选[guide.for.edu.sg 176ms]
cf.xreak.top:443#US 联通优选[cf.xreak.top 178ms]
store.ubisoft.com:443#US 联通优选[store.ubisoft.com 179ms]
kniu.cc:443#DE 联通优选[kniu.cc 179ms]
example.com:443#US 联通优选[example.com 180ms]
informahealthcare.com:443#US 联通优选[informahealthcare.com 180ms]
www.sage.com:443#US 联通优选[www.sage.com 181ms]
smapi.xystem138.com:443#US 联通优选[smapi.xystem138.com 181ms]
53.fs1.hubspotusercontent-na1.net:443#US 联通优选[53.fs1.hubspotusercontent-na1.net 182ms]
fbi.gov:443#US 联通优选[fbi.gov 184ms]
uspto.gov:443#US 联通优选[uspto.gov 184ms]
my.vultr.com:443#US 联通优选[my.vultr.com 184ms]
api2-ide.imgnxa.com:443#US 联通优选[api2-ide.imgnxa.com 185ms]
www.scayle.com:443#US 联通优选[www.scayle.com 185ms]
garuda-indonesia.com:443#US 联通优选[garuda-indonesia.com 186ms]
www.giannidelprete.it:443#US 联通优选[www.giannidelprete.it 186ms]
www.petronaftco.com:443#US 联通优选[www.petronaftco.com 186ms]
appstorrent.ru:443#HK 联通优选[appstorrent.ru 186ms]
www.dentoncounty.gov:443#US 联通优选[www.dentoncounty.gov 186ms]
redis.io:443#HK 联通优选[redis.io 187ms]
registry.npmjs.org:443#US 联通优选[registry.npmjs.org 187ms]
rocketreach.co:443#US 联通优选[rocketreach.co 188ms]
ip.sb:443#US 联通优选[ip.sb 188ms]
store.ubi.com:443#US 联通优选[store.ubi.com 188ms]
www.visa.com.au:443#US 联通优选[www.visa.com.au 188ms]
registry.yarnpkg.com:443#US 联通优选[registry.yarnpkg.com 188ms]
www.lbl.gov:443#US 联通优选[www.lbl.gov 188ms]
ping.pe:443#HK 联通优选[ping.pe 188ms]
syncfusion.com:443#US 联通优选[syncfusion.com 189ms]
www.gov.il:443#US 联通优选[www.gov.il 189ms]
bitsight.com:443#US 联通优选[bitsight.com 189ms]
www.oopt.eu.cc:443#HK 联通优选[www.oopt.eu.cc 189ms]
networksolutions.com:443#HK 联通优选[networksolutions.com 190ms]
scalacube.com:443#US 联通优选[scalacube.com 190ms]
mvnrepository.com:443#US 联通优选[mvnrepository.com 190ms]
email.lg.com:443#US 联通优选[email.lg.com 191ms]
api.producthunt.com:443#US 联通优选[api.producthunt.com 192ms]
constitution.congress.gov:443#US 联通优选[constitution.congress.gov 192ms]
www.visa.com.tw:443#US 联通优选[www.visa.com.tw 192ms]
ovpnspider.com:443#HK 联通优选[ovpnspider.com 192ms]
hlevakha.gov.ua:443#US 联通优选[hlevakha.gov.ua 192ms]
hsl.upstate.edu:443#US 联通优选[hsl.upstate.edu 193ms]
prizepicks.com:443#US 联通优选[prizepicks.com 194ms]
www.5h.com:443#HK 联通优选[www.5h.com 194ms]
singapore.com:443#US 联通优选[singapore.com 195ms]
www.crazygames.fr:443#US 联通优选[www.crazygames.fr 195ms]
wppaunz.com:443#US 联通优选[wppaunz.com 195ms]
www.hypixel.net:443#US 联通优选[www.hypixel.net 196ms]
js.org:443#US 联通优选[js.org 197ms]
www.mediafire.com:443#US 联通优选[www.mediafire.com 197ms]
form.assaabloy.com:443#US 联通优选[form.assaabloy.com 198ms]
help.kolet.com:443#US 联通优选[help.kolet.com 198ms]
page.mercer.com:443#US 联通优选[page.mercer.com 199ms]
www.postman.com:443#HK 联通优选[www.postman.com 199ms]
www.carousell.sg:443#US 联通优选[www.carousell.sg 200ms]
nodejs.org:443#US 联通优选[nodejs.org 201ms]
www.whoer.net:443#HK 联通优选[www.whoer.net 202ms]
saas.sin.fan:443#US 联通优选[saas.sin.fan 202ms]
www.broadcom.com:443#US 联通优选[www.broadcom.com 202ms]
jquery.com:443#US 联通优选[jquery.com 202ms]
www.visa.com.hk:443#HK 联通优选[www.visa.com.hk 202ms]
debot.ai:443#US 联通优选[debot.ai 203ms]
worldvectorlogo.com:443#US 联通优选[worldvectorlogo.com 203ms]
packtpub.com:443#US 联通优选[packtpub.com 203ms]
www.epicgames.com:443#HK 联通优选[www.epicgames.com 203ms]
www.acces-maroc.ma:443#US 联通优选[www.acces-maroc.ma 203ms]
www.itedev.com:443#HK 联通优选[www.itedev.com 204ms]
leawo.org:443#US 联通优选[leawo.org 205ms]
oxylabs.io:443#US 联通优选[oxylabs.io 208ms]
pure.coupert.com:443#US 联通优选[pure.coupert.com 208ms]
www.doiting.com:443#US 联通优选[www.doiting.com 209ms]
www.apnic.net:443#US 联通优选[www.apnic.net 209ms]
www.akasantech.com:443#US 联通优选[www.akasantech.com 209ms]
mogas.com:443#HK 联通优选[mogas.com 210ms]
www.visa.com.sg:443#US 联通优选[www.visa.com.sg 211ms]
cf-ip-site.vov.moe:443#HK 联通优选[cf-ip-site.vov.moe 212ms]
thebeat.gehealthcare.com:443#US 联通优选[thebeat.gehealthcare.com 213ms]
videodelivery.net:443#US 联通优选[videodelivery.net 214ms]
mskcc.org:443#US 联通优选[mskcc.org 214ms]
visa.com:443#HK 联通优选[visa.com 214ms]
www.revechat.com:443#US 联通优选[www.revechat.com 214ms]
images.chesscomfiles.com:443#US 联通优选[images.chesscomfiles.com 215ms]
cfplus.255520.xyz:443#HK 联通优选[cfplus.255520.xyz 215ms]
www.applevis.com:443#US 联通优选[www.applevis.com 216ms]
support.communilink.net:443#US 联通优选[support.communilink.net 216ms]
www.moc.gov.tw:443#US 联通优选[www.moc.gov.tw 216ms]
www.vmware.com:443#US 联通优选[www.vmware.com 217ms]
icook.hk:443#US 联通优选[icook.hk 217ms]
www.speedtest.net:443#US 联通优选[www.speedtest.net 218ms]
99.co:443#US 联通优选[99.co 218ms]
investor.apple.com:443#HK 联通优选[investor.apple.com 219ms]
cdn.sketch.com:443#US 联通优选[cdn.sketch.com 220ms]
www.ventusky.com:443#US 联通优选[www.ventusky.com 221ms]
login.rockwellautomation.com:443#US 联通优选[login.rockwellautomation.com 222ms]
fictiv.com:443#US 联通优选[fictiv.com 223ms]
openai.com:443#US 联通优选[openai.com 224ms]
www.udacity.com:443#US 联通优选[www.udacity.com 224ms]
development.ihg.com:443#US 联通优选[development.ihg.com 224ms]
dango.co:443#HK 联通优选[dango.co 225ms]
sourceforge.net:443#US 联通优选[sourceforge.net 226ms]
m.iyf.tv:443#US 联通优选[m.iyf.tv 228ms]
unpkg.com:443#US 联通优选[unpkg.com 229ms]
staticdelivery.nexusmods.com:443#US 联通优选[staticdelivery.nexusmods.com 230ms]
101yaoye.com:443#DE 联通优选[101yaoye.com 231ms]
static.elfsight.com:443#US 联通优选[static.elfsight.com 232ms]
hitcon.org:443#US 联通优选[hitcon.org 232ms]
www.eccu.edu:443#US 联通优选[www.eccu.edu 233ms]
flightradar24.com:443#US 联通优选[flightradar24.com 234ms]
www.nomios.com:443#US 联通优选[www.nomios.com 235ms]
hubspot.com:443#US 联通优选[hubspot.com 235ms]
www.dbs.com.sg:443#US 联通优选[www.dbs.com.sg 236ms]
egov.uscis.gov:443#US 联通优选[egov.uscis.gov 237ms]
versantstore.pearson.com:443#US 联通优选[versantstore.pearson.com 242ms]
www.zendesk.com:443#US 联通优选[www.zendesk.com 245ms]
www.stayaka.com:443#US 联通优选[www.stayaka.com 250ms]
hostinger.com:443#US 联通优选[hostinger.com 250ms]
www.wto.org:443#US 联通优选[www.wto.org 251ms]
rankmath.com:443#US 联通优选[rankmath.com 252ms]
kali.download:443#US 联通优选[kali.download 254ms]
www.copilot.com:443#US 联通优选[www.copilot.com 254ms]
p.etime.vip:443#NL 联通优选[p.etime.vip 255ms]
dx.doi.org:443#US 联通优选[dx.doi.org 256ms]
stonexbullion.com:443#US 联通优选[stonexbullion.com 256ms]
linear.app:443#US 联通优选[linear.app 256ms]
zoominfo.com:443#US 联通优选[zoominfo.com 256ms]
academy.7shifts.com:443#US 联通优选[academy.7shifts.com 257ms]
alternativeto.net:443#US 联通优选[alternativeto.net 257ms]
www.whatismyip.com:443#US 联通优选[www.whatismyip.com 257ms]
pubs.acs.org:443#US 联通优选[pubs.acs.org 258ms]
jobsdb.com:443#US 联通优选[jobsdb.com 259ms]
elegantthemes.com:443#US 联通优选[elegantthemes.com 259ms]
sunkist.com:443#US 联通优选[sunkist.com 259ms]
aimagazine.com:443#US 联通优选[aimagazine.com 259ms]
aftership.com:443#US 联通优选[aftership.com 260ms]
www.chess.com:443#US 联通优选[www.chess.com 261ms]
gitlab.com:443#US 联通优选[gitlab.com 261ms]
www.roche.com:443#US 联通优选[www.roche.com 261ms]
mail.murata.com:443#US 联通优选[mail.murata.com 263ms]
cf.777791.xyz:443#NL 联通优选[cf.777791.xyz 263ms]
codeforces.com:443#US 联通优选[codeforces.com 263ms]
absen.com:443#US 联通优选[absen.com 264ms]
spirol.com:443#US 联通优选[spirol.com 264ms]
stores.staples.com:443#US 联通优选[stores.staples.com 264ms]
www.elysee.fr:443#US 联通优选[www.elysee.fr 264ms]
www.people.inc:443#US 联通优选[www.people.inc 264ms]
investorrelations.medtronic.com:443#US 联通优选[investorrelations.medtronic.com 264ms]
time.is:443#US 联通优选[time.is 264ms]
envato.com:443#US 联通优选[envato.com 265ms]
funko.com:443#US 联通优选[funko.com 266ms]
hentaiverse.org:443#US 联通优选[hentaiverse.org 266ms]
newsroom.avalara.com:443#US 联通优选[newsroom.avalara.com 266ms]
salaryexpert.com:443#US 联通优选[salaryexpert.com 266ms]
linkvertise.com:443#US 联通优选[linkvertise.com 266ms]
mfa.gov.ua:443#US 联通优选[mfa.gov.ua 267ms]
www.npmjs.com:443#US 联通优选[www.npmjs.com 268ms]
dogechain.info:443#US 联通优选[dogechain.info 268ms]
dynadot.com:443#US 联通优选[dynadot.com 268ms]
uptimerobot.com:443#US 联通优选[uptimerobot.com 269ms]
centerofthewest.org:443#US 联通优选[centerofthewest.org 269ms]
buyshoes.shop:443#US 联通优选[buyshoes.shop 269ms]
www.meteorelectrical.com:443#US 联通优选[www.meteorelectrical.com 270ms]
academy.mastercard.com:443#US 联通优选[academy.mastercard.com 270ms]
www.shopify.com:443#US 联通优选[www.shopify.com 270ms]
coreweave.com:443#US 联通优选[coreweave.com 270ms]
www.deepl.com:443#US 联通优选[www.deepl.com 270ms]
clickhouse.com:443#US 联通优选[clickhouse.com 270ms]
www.blibli.com:443#US 联通优选[www.blibli.com 270ms]
spring.io:443#US 联通优选[spring.io 271ms]
sellerlogic.com:443#US 联通优选[sellerlogic.com 271ms]
chrono24.com:443#US 联通优选[chrono24.com 272ms]
www.mastervolt.com:443#US 联通优选[www.mastervolt.com 272ms]
www.ox.ac.uk:443#US 联通优选[www.ox.ac.uk 273ms]
duggal.com:443#US 联通优选[duggal.com 273ms]
qoj.ac:443#US 联通优选[qoj.ac 273ms]
api.uniapi.io:443#US 联通优选[api.uniapi.io 273ms]
journeys.com:443#US 联通优选[journeys.com 274ms]
cdnjs.loli.net:443#US 联通优选[cdnjs.loli.net 274ms]
moodle.org:443#US 联通优选[moodle.org 274ms]
www.bis.gov:443#US 联通优选[www.bis.gov 274ms]
dev.graco.com:443#US 联通优选[dev.graco.com 274ms]
encryptedsni.com:443#US 联通优选[encryptedsni.com 274ms]
kickstarter.com:443#US 联通优选[kickstarter.com 274ms]
assets.bizclikmedia.net:443#US 联通优选[assets.bizclikmedia.net 274ms]
9mod.com:443#US 联通优选[9mod.com 275ms]
www.canadatype.com:443#US 联通优选[www.canadatype.com 275ms]
cdn.7zz.cn:443#US 联通优选[cdn.7zz.cn 275ms]
s.bookcdn.com:443#US 联通优选[s.bookcdn.com 275ms]
digitalocean.com:443#US 联通优选[digitalocean.com 275ms]
www.sloomb.com:443#US 联通优选[www.sloomb.com 275ms]
aakashgupta.substack.com:443#US 联通优选[aakashgupta.substack.com 275ms]
www.trumpgolf.com:443#US 联通优选[www.trumpgolf.com 275ms]
hzytjy.cn:443#US 联通优选[hzytjy.cn 276ms]
dash.domain.digitalplat.org:443#US 联通优选[dash.domain.digitalplat.org 277ms]
www.redboxtools.com:443#US 联通优选[www.redboxtools.com 277ms]
ncc.gov.ng:443#US 联通优选[ncc.gov.ng 277ms]
cloudflare-ip.mofashi.ltd:443#HK 联通优选[cloudflare-ip.mofashi.ltd 278ms]
sanctuarywealth.com:443#US 联通优选[sanctuarywealth.com 278ms]
japan.com:443#US 联通优选[japan.com 278ms]
ikankeji.com:443#US 联通优选[ikankeji.com 278ms]
kwiat.com:443#US 联通优选[kwiat.com 279ms]
crinacle.com:443#US 联通优选[crinacle.com 281ms]
www.trump.com:443#US 联通优选[www.trump.com 281ms]
go1.dematic.com:443#US 联通优选[go1.dematic.com 282ms]
vps.cheng2001.top:443#US 联通优选[vps.cheng2001.top 283ms]
www.trumpinternationalrealty.com:443#US 联通优选[www.trumpinternationalrealty.com 283ms]
easylist.to:443#US 联通优选[easylist.to 284ms]
builtbybuffalo.com:443#US 联通优选[builtbybuffalo.com 286ms]
cdnjs.com:443#US 联通优选[cdnjs.com 287ms]
s.ee:443#US 联通优选[s.ee 287ms]
www.dwk.com:443#US 联通优选[www.dwk.com 287ms]
cf.qq.ms:443#NL 联通优选[cf.qq.ms 290ms]
aandd.co.jp:443#US 联通优选[aandd.co.jp 290ms]
snipaste1.speedip.eu.org:443#US 联通优选[snipaste1.speedip.eu.org 291ms]
www2.rarbggo.to:443#US 联通优选[www2.rarbggo.to 292ms]
www.hugedomains.com:443#US 联通优选[www.hugedomains.com 294ms]
pttime.org:443#US 联通优选[pttime.org 294ms]
yong.880805.xyz:443#US 联通优选[yong.880805.xyz 296ms]
www.botafogo.com.br:443#US 联通优选[www.botafogo.com.br 297ms]
www.transgenderdor.org:443#US 联通优选[www.transgenderdor.org 297ms]
www.jp.pima.gov:443#US 联通优选[www.jp.pima.gov 298ms]
www.swowd.com:443#IN 联通优选[www.swowd.com 300ms]
cdn.tzpro.xyz:443#US 联通优选[cdn.tzpro.xyz 300ms]
i.pages.dev:443#US 联通优选[i.pages.dev 302ms]
www.jsdelivr.com:443#US 联通优选[www.jsdelivr.com 305ms]
servo.org:443#US 联通优选[servo.org 305ms]
img.imgdd.com:443#US 联通优选[img.imgdd.com 305ms]
dexari.com:443#US 联通优选[dexari.com 305ms]
cf2.996616.xyz:443#IN 联通优选[cf2.996616.xyz 306ms]
i.111666.best:443#US 联通优选[i.111666.best 306ms]
www.proxyrarbg.to:443#US 联通优选[www.proxyrarbg.to 306ms]
vayyar.com:443#US 联通优选[vayyar.com 308ms]
emos.prlo.de:443#US 联通优选[emos.prlo.de 309ms]
cdn.violet.vin:443#US 联通优选[cdn.violet.vin 311ms]
www.timbuktutravel.com:443#US 联通优选[www.timbuktutravel.com 312ms]
macked.app:443#US 联通优选[macked.app 312ms]
neko.cloudflaree.eu.org:443#US 联通优选[neko.cloudflaree.eu.org 313ms]
www.galgamex.net:443#IN 联通优选[www.galgamex.net 314ms]
img.css.sd:443#IN 联通优选[img.css.sd 314ms]
2x.nz:443#US 联通优选[2x.nz 315ms]
yong.m123.org:443#US 联通优选[yong.m123.org 320ms]
sharray.net:443#US 联通优选[sharray.net 322ms]
liziye.pages.dev:443#US 联通优选[liziye.pages.dev 323ms]
www.vastnovel.com:443#US 联通优选[www.vastnovel.com 324ms]
nist.gov:443#US 联通优选[nist.gov 327ms]
elron.ee:443#ES 联通优选[elron.ee 331ms]
www.cancilleria.gov.co:443#US 联通优选[www.cancilleria.gov.co 331ms]
cf.090227.xyz:443#US 联通优选[cf.090227.xyz 332ms]
img.856518.xyz:443#US 联通优选[img.856518.xyz 332ms]
cdn.cnno.de:443#IN 联通优选[cdn.cnno.de 355ms]
www.maxcom.de:443#ES 联通优选[www.maxcom.de 389ms]
autz.org:443#US 联通优选[autz.org 489ms]
ooo.0o0.ooo:443#US 联通优选[ooo.0o0.ooo 590ms]
pt.btschool.club:443#US 联通优选[pt.btschool.club 600ms]
www.owlgraphic.com:443#US 联通优选[www.owlgraphic.com 611ms]
cf.yj250.bond:443#US 联通优选[cf.yj250.bond 628ms]
api-scout.reflexapi.net:443#US 联通优选[api-scout.reflexapi.net 630ms]
neko.cloudd.eu.org:443#US 联通优选[neko.cloudd.eu.org 632ms]
cdn.204910.best:443#US 联通优选[cdn.204910.best 642ms]
kernelsu.com:443#US 联通优选[kernelsu.com 646ms]
ippure.com:443#US 联通优选[ippure.com 649ms]
deepseek.com.hk:443#US 联通优选[deepseek.com.hk 655ms]
i.jpg.dog:443#US 联通优选[i.jpg.dog 658ms]
i.pixiv.nl:443#US 联通优选[i.pixiv.nl 659ms]
aqua-aria.company:443#US 联通优选[aqua-aria.company 674ms]
bizclikmedia.com:443#US 联通优选[bizclikmedia.com 674ms]
rarbg.proxyninja.org:443#US 联通优选[rarbg.proxyninja.org 928ms]
47bt.com:443#US 联通优选[47bt.com 1188ms]
cfip-ct.stoeaves.us.ci:443#US 联通优选[cfip-ct.stoeaves.us.ci 1223ms]
cdn.555586.xyz:443#US 联通优选[cdn.555586.xyz 1280ms]
www.xiaoshuofen.com:443#US 联通优选[www.xiaoshuofen.com 1379ms]
cf.nyanya.moe:443#US 联通优选[cf.nyanya.moe 1419ms]
lt.1930812.xyz:443#US 联通优选[lt.1930812.xyz 1471ms]
img.dexbug.com:443#US 联通优选[img.dexbug.com 1519ms]
cdn.fiatnorm.us.kg:443#US 联通优选[cdn.fiatnorm.us.kg 1927ms]
cf.468123.xyz:443#US 联通优选[cf.468123.xyz 1986ms]
sci-hub.al:443#US 联通优选[sci-hub.al 5799ms]
t.213891.xyz:443#US 联通优选[t.213891.xyz 6214ms],
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

# 明确属于永久性失败或限流的特征：命中则不再重试，避免白耗 Cloudflare Worker 额度
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 429",
    "too many requests",
    "quota",
    "refused",
    "econnrefused",
    "nxdomain",
    "enotfound",
    "no such host",
    "invalid",
    "unauthorized",
    "auth failed",
)

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _is_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def split_host_port(endpoint: str, default_port: int = 443) -> tuple[str, int]:
    """拆分归一化后的 `host:port` 或 `[v6]:port`。"""
    text = endpoint.strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
        if match:
            return match.group(1), int(match.group(2) or default_port)
    if ":" in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return text, default_port


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    vpngate_extra_mirrors: tuple[str, ...] = DEFAULT_VPNGATE_EXTRA_MIRRORS
    check_retries: int = 1
    edge_per_node: int = 3
    fast_latency_ms: int = 1500
    edge_probe_timeout: float = 3.5
    probe_edges: bool = True
    merge_mirror: bool = True

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            domain = os.environ.get("DOMAIN", "").strip()
            if domain:
                raw_worker = f"https://{domain}/check?sstp=vpn:vpn@"
        worker_base = normalize_worker_base(raw_worker)

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        if "VPNGATE_EXTRA_MIRRORS" in os.environ:
            extra_mirrors = tuple(
                u.strip() for u in os.environ["VPNGATE_EXTRA_MIRRORS"].split(",") if u.strip()
            )
        else:
            extra_mirrors = DEFAULT_VPNGATE_EXTRA_MIRRORS

        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_base=worker_base,
            concurrency=_env_int("CHECK_CONCURRENCY", 20, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 150),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=derive_nodes_url(),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 50),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 30),
            vpngate_extra_mirrors=extra_mirrors,
            check_retries=_env_int("CHECK_RETRIES", 1, minimum=0),
            edge_per_node=_env_int("EDGE_PER_NODE", 3, minimum=1),
            fast_latency_ms=_env_int("FAST_LATENCY_MS", 1500, minimum=0),
            edge_probe_timeout=_env_float("EDGE_PROBE_TIMEOUT", 3.5, minimum=0.5),
            probe_edges=_env_bool("PROBE_EDGES", True),
            merge_mirror=_env_bool("MERGE_MIRROR", True),
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    if retries > 0:
        retry: Retry | int = Retry(
            total=retries,
            connect=retries,
            read=retries,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            raise_on_status=False,
        )
    else:
        retry = 0
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析（支持多源合并扩大候选池）
# ---------------------------------------------------------------------------
def _parse_mirror_response(resp: requests.Response) -> list[dict[str, Any]]:
    text = resp.text or ""
    head = "\n".join(text.splitlines()[:10])
    if "HostName" in head:
        return parse_csv(text)
    return parse_mirror_json(resp.json())


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    combined: list[dict[str, Any]] = []
    has_primary = False
    mirror_hits = 0

    try:
        log("VPN GATE", f"获取官方 API: {cfg.vpngate_api}")
        resp = session.get(cfg.vpngate_api, timeout=cfg.http_timeout)
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
            combined.extend(rows)
            has_primary = True
        else:
            log("VPN GATE", "主源(官方 API) 返回 0 行数据")
    except Exception as exc:  # noqa: BLE001 - 需要降级/合并镜像
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    raw_mirrors: list[str] = []
    for url in (*cfg.vpngate_extra_mirrors, cfg.vpngate_mirror):
        cleaned = (url or "").strip()
        if cleaned and cleaned not in raw_mirrors:
            raw_mirrors.append(cleaned)

    # 本地集成测试仅 mock 主源时不意外访问外网默认镜像；若显式提供本地镜像桩则正常执行
    if _is_loopback_url(cfg.vpngate_api):
        raw_mirrors = [u for u in raw_mirrors if _is_loopback_url(u)]

    if cfg.merge_mirror or not combined:
        mirror_timeout = min(cfg.http_timeout, 25.0)
        for url in raw_mirrors:
            try:
                label = "补充镜像" if combined else "回退镜像"
                log("VPN GATE", f"获取{label}: {url}")
                resp = session.get(url, timeout=mirror_timeout)
                resp.raise_for_status()
                rows = _parse_mirror_response(resp)
                if rows:
                    log("VPN GATE", f"{label}获取到 {len(rows)} 个原始节点")
                    combined.extend(rows)
                    mirror_hits += 1
                    if not cfg.merge_mirror:
                        break
            except Exception as exc:  # noqa: BLE001
                log("VPN GATE", f"镜像获取失败(忽略继续): {exc}")

    if not combined:
        die("VPN GATE", "官方 API 与回退镜像均不可用，数据源完全失败")

    if has_primary and mirror_hits:
        source = (
            f"vpngate.net/api/iphone + {mirror_hits} mirrors"
            if mirror_hits > 1
            else "vpngate.net/api/iphone + github-mirror"
        )
    elif has_primary:
        source = "vpngate.net/api/iphone"
    elif mirror_hits == 1:
        source = "github-mirror"
    else:
        source = f"{mirror_hits} mirrors"
    return combined, source


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    """按 (host, port) 与 (ip, port) 双重去重，避免多源合并后重复检测同一台机器。"""
    seen_host: set[tuple[str, int]] = set()
    seen_ip: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        host_key = (node.host, node.port)
        ip_key = (node.ip, node.port)
        if host_key in seen_host or (node.ip and ip_key in seen_ip):
            continue
        seen_host.add(host_key)
        if node.ip:
            seen_ip.add(ip_key)
        unique.append(node)
    return unique


def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def classify_network(org: str | None, is_datacenter: bool | None) -> str:
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    upper = (org or "").upper()
    if upper:
        if any(keyword in upper for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(keyword in upper for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测（智能重试 + HTTP 429 熔断，保护 Cloudflare Worker 免费额度）
# ---------------------------------------------------------------------------
def _is_retryable_failure(result: dict[str, Any]) -> bool:
    if result.get("success") or result.get("rate_limited"):
        return False
    err = str(result.get("error") or "").lower()
    if not err:
        return True
    return not any(marker in err for marker in NON_RETRYABLE_ERROR_MARKERS)


def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
        }
    )
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            if response.status_code == 429:
                result["rate_limited"] = True
            return result

        payload = response.json()
        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = payload.get("responseTime")
        result["colo"] = payload.get("colo")
        result["error"] = None if success else (
            payload.get("error") or payload.get("message") or "check failed"
        )

        exit_info = payload.get("exit") or {}
        if success and exit_info:
            asn = exit_info.get("asn") or {}
            org = str(asn.get("org") or asn.get("name") or "")
            result["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            result["residential"] = classify_network(org, exit_info.get("is_datacenter"))
        elif success:
            result["residential"] = "unknown"
        return result
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["worker_error"] = True
        return result


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    retries: int = 0,
    retry_delay: float = 1.5,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if stop_event is not None and stop_event.is_set():
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "Worker 限流保护，已跳过剩余检测",
                "worker_error": True,
                "rate_limited": True,
                "residential": "unknown",
                "attempts": 0,
            }
        )
        return stub

    attempts = 1
    result = _check_once(node, session, worker_base, timeout)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result

    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            time.sleep(retry_delay)
        attempts += 1
        result = _check_once(node, session, worker_base, timeout)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break

    result["attempts"] = attempts
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    retries = 0 if _is_loopback_url(cfg.worker_base) else cfg.check_retries
    stop_event = threading.Event()
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = {
            pool.submit(
                check_one, node, session, cfg.worker_base, cfg.check_timeout, retries, 1.5, stop_event
            ): node
            for node in nodes
        }
        pending = set(futures)
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                results.append(future.result())
        except TimeoutError:
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")

    timed_out = 0
    for future in pending:
        node = futures[future]
        if future.done() and not future.cancelled():
            # 截止瞬间刚好完成的请求，结果依然有效，不要丢掉
            try:
                results.append(future.result())
                continue
            except Exception:  # noqa: BLE001
                pass
        future.cancel()
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "整体检测超时，未完成",
                "worker_error": False,
                "residential": "unknown",
                "attempts": 0,
            }
        )
        results.append(stub)
        timed_out += 1

    if stop_event.is_set():
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已自动熔断剩余检测以保护免费额度")
    return results, timed_out


# ---------------------------------------------------------------------------
# 优选入口（API 合并 + Cloudflare 探活 + 443/非 443 交替排序；零 Worker 额度消耗）
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def probe_one_edge(endpoint: str, timeout: float) -> tuple[str, int, bool, int | None]:
    """执行 TCP/TLS + /cdn-cgi/trace 校验，剔除失联或已脱离 Cloudflare 的优选入口。"""
    host, port = split_host_port(endpoint, 443)
    is_ip = _is_ip_literal(host)
    # 使用入口自身域名做 SNI/Host 校验（不能使用 workers.dev，否则第三方 CF 域会拒绝 SNI）
    sni = None if is_ip else host
    req_host = "cloudflare.com" if is_ip else host
    req = (
        f"GET /cdn-cgi/trace HTTP/1.1\r\n"
        f"Host: {req_host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port not in NON_TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
                    tls_sock.sendall(req)
                    raw = _recv_http_sample(tls_sock)
            else:
                sock.sendall(req)
                raw = _recv_http_sample(sock)

        first_line = raw.splitlines()[0].lower() if raw else ""
        lower = raw.lower()
        is_cf = ("colo=" in lower) or (
            "200 ok" in first_line and ("cf-ray:" in lower or "server: cloudflare" in lower)
        )
        if not is_cf:
            return endpoint, port, False, None
        ms = int((time.monotonic() - t0) * 1000)
        return endpoint, port, True, ms
    except Exception:  # noqa: BLE001
        return endpoint, port, False, None


def _recv_http_sample(sock: socket.socket, limit: int = 4096) -> str:
    chunks: list[bytes] = []
    received = 0
    while received < limit:
        try:
            data = sock.recv(min(2048, limit - received))
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        received += len(data)
        if b"colo=" in data.lower():
            break
    return b"".join(chunks).decode("utf-8", errors="ignore")


def probe_edge_hosts(endpoints: list[str], timeout: float) -> list[str]:
    """并发探活优选入口，按延迟排序并交替排列 443 与非 443 端口，同时输出失效名单。"""
    if not endpoints:
        return []
    alive_443: list[tuple[int, str]] = []
    alive_other: list[tuple[int, str]] = []
    failed: list[str] = []
    workers = min(16, max(1, len(endpoints)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_one_edge, ep, timeout) for ep in endpoints]
        for fut in as_completed(futures):
            ep, port, ok, ms = fut.result()
            if ok and ms is not None:
                if port == 443:
                    alive_443.append((ms, ep))
                else:
                    alive_other.append((ms, ep))
            else:
                failed.append(ep)

    alive_443.sort(key=lambda x: x[0])
    alive_other.sort(key=lambda x: x[0])

    interleaved: list[str] = []
    i = j = 0
    while i < len(alive_443) or j < len(alive_other):
        if i < len(alive_443):
            interleaved.append(alive_443[i][1])
            i += 1
        if j < len(alive_other):
            interleaved.append(alive_other[j][1])
            j += 1

    log(
        "EDGE POOL",
        f"真 CF 优选探活: 候选 {len(endpoints)} -> 可用 {len(interleaved)} "
        f"(443端口 {len(alive_443)} / 其他端口 {len(alive_other)})",
    )
    if failed:
        log("EDGE POOL", f"失效/非CF优选入口 ({len(failed)}): {', '.join(sorted(failed))}")
    return interleaved


def resolve_edge_hosts(cfg: Config, session: requests.Session) -> tuple[list[str], int]:
    """返回 (可用优选入口列表, 合并去重后的总候选入口数)。"""
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in api_endpoints + list(cfg.edge_hosts):
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    total_candidates = len(combined)
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 合并 {total_candidates} 个",
    )
    if cfg.probe_edges and not _is_loopback_url(cfg.worker_base):
        probed = probe_edge_hosts(combined, cfg.edge_probe_timeout)
        if probed:
            return probed, total_candidates
        log("EDGE POOL", "探活全部失败，回退使用原始合并列表")
    return combined, total_candidates


def get_combined_edge_hosts(cfg: Config, session: requests.Session) -> list[str]:
    active, _ = resolve_edge_hosts(cfg, session)
    return active


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    worker_host: str,
    duration_s: float,
    timed_out: int,
    edge_total: int = 0,
    edge_alive: int = 0,
    worker_requests: int = 0,
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        code = (node.get("country_code") or "").upper() or "??"
        name = node.get("country") or COUNTRY_ZH.get(code) or code
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(
            key=lambda n: (n.get("residential") != "residential", n.get("latency_ms") is None, n.get("latency_ms") or 0)
        )

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "worker_requests": worker_requests,
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "edge_total": edge_total,
        "edge_alive": edge_alive,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    """生成订阅清单；住宅与低延迟出口分配多条不同主机的活跃优选入口互为备份。"""
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    lines: list[str] = []
    seen_links: set[str] = set()
    index = 0
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for code, group in ordered:
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        nodes = sorted(
            group["nodes"],
            key=lambda n: (n.get("residential") != "residential", n.get("latency_ms") is None, n.get("latency_ms") or 0),
        )
        residential = [n for n in nodes if n.get("residential") == "residential"]
        others = [n for n in nodes if n.get("residential") != "residential"]
        res_picked = (
            residential
            if cfg.max_residential_per_country == 0
            else residential[: cfg.max_residential_per_country]
        )
        other_picked = (
            others
            if cfg.max_datacenter_per_country == 0
            else others[: cfg.max_datacenter_per_country]
        )
        chosen = res_picked + other_picked
        counters = {"residential": 0, "datacenter": 0, "unknown": 0}
        for node in chosen:
            link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            if link in seen_links:
                continue
            seen_links.add(link)
            kind_key = node.get("residential") if node.get("residential") in counters else "unknown"
            counters[kind_key] += 1
            kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[kind_key]

            latency = node.get("latency_ms")
            is_fast = latency is not None and latency <= cfg.fast_latency_ms
            copies = cfg.edge_per_node if (kind_key == "residential" or is_fast) else 1
            copies = max(1, min(copies, len(edge_hosts)))

            # 优先为同一节点挑选不同优选域名，避免 443/8443 重复绑定到同一个域名上
            used_hosts: set[str] = set()
            picked_entries: list[str] = []
            scanned = 0
            while len(picked_entries) < copies and scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                scanned += 1
                cand_host, _ = split_host_port(candidate, 443)
                if cand_host not in used_hosts:
                    used_hosts.add(cand_host)
                    picked_entries.append(candidate)

            fallback_scanned = 0
            while len(picked_entries) < copies and fallback_scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                fallback_scanned += 1
                if candidate not in picked_entries:
                    picked_entries.append(candidate)

            for line_idx, entry in enumerate(picked_entries, start=1):
                suffix = f"-线{line_idx}" if len(picked_entries) > 1 else ""
                remark = sanitize_remark(f"{name}-{kind}-{counters[kind_key]:02d}{suffix}")
                lines.append(f"{entry}#{remark}${link}")
    return "\n".join(lines) + ("\n" if lines else "")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def write_outputs(
    data: dict[str, Any], cfg: Config, edge_hosts: list[str]
) -> tuple[str, str, str, str]:
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    data["stats"]["exported_nodes"] = len([line for line in nodes_text.splitlines() if line.strip()])

    atomic_write_text(data_path, json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>out.textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>out.textContent='加载失败: '+e)</script></html>"
        )
    atomic_write_text(html_path, html)
    atomic_write_text(nodes_path, nodes_text)
    return data_path, html_path, nodes_path, nodes_text


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    worker_reqs = stats.get("worker_requests", 0)
    quota_pct = (worker_reqs / CF_FREE_DAILY_REQUESTS) * 100
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 已检测 | {stats['checked']} |\n",
        f"| 可用出口 | {stats['success']} |\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| Worker 请求消耗 | {worker_reqs}（占免费日额 {quota_pct:.2f}%）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 活跃优选入口 | {stats.get('edge_alive', 0)} / {stats.get('edge_total', 0)} |\n",
        f"| 订阅输出行数 | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 |\n| :--- | ---: | ---: |\n")
        for group in top:
            rows.append(f"| {group['name']}（{group['code']}）| {group['count']} | {group['residential']} |\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def _display_path(path: str) -> str:
    try:
        return os.path.relpath(path, REPO_DIR)
    except ValueError:
        return path


def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    # 外部抓取用带重试会话；Worker 检测关闭底层自动重试，严格控制免费额度消耗
    api_session = make_session(pool_size=8, retries=2)
    worker_session = make_session(pool_size=cfg.concurrency, retries=0)

    log("CONFIG", f"检测地址: {cfg.worker_base.rsplit('?', 1)[0]}?sstp=***")
    log(
        "CONFIG",
        f"并发 {cfg.concurrency}, 重试 {cfg.check_retries}, 单节点超时 {cfg.check_timeout}s, "
        f"检测上限 {cfg.max_check_nodes or '不限'}, 优质节点入口倍数 x{cfg.edge_per_node}",
    )

    rows, source = fetch_vpngate(cfg, api_session)
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

    unique_nodes = prioritize(dedupe_nodes(sstp_nodes))
    total_unique = len(unique_nodes)
    if cfg.max_check_nodes > 0 and total_unique > cfg.max_check_nodes:
        unique_nodes = unique_nodes[: cfg.max_check_nodes]
        log(
            "VPN GATE",
            f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique} "
            f"(按额度上限截取前 {len(unique_nodes)} 个优质候选)",
        )
    else:
        log("VPN GATE", f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique}")

    log("CLOUDFLARE WORKER", f"提交检测: {len(unique_nodes)}")

    check_started = time.time()
    results, timed_out = check_all(unique_nodes, worker_session, cfg)
    elapsed = time.time() - check_started

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]
    worker_requests = sum(int(r.get("attempts") or 0) for r in results)
    quota_pct = (worker_requests / CF_FREE_DAILY_REQUESTS) * 100

    log(
        "CLOUDFLARE WORKER",
        f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, "
        f"实际消耗 Worker 请求 {worker_requests} 次（占免费日额 {quota_pct:.2f}%）, 用时 {elapsed:.1f}s",
    )

    if unique_nodes and not success and len(worker_errors) == len(unique_nodes):
        die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")

    if unique_nodes and not success:
        die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
        die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )

    edge_hosts, edge_total = resolve_edge_hosts(cfg, api_session)
    edge_alive = len(edge_hosts)

    worker_host = urlsplit(cfg.worker_base).netloc or "unknown"
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        worker_host=worker_host,
        duration_s=time.time() - started,
        timed_out=timed_out,
        edge_total=edge_total,
        edge_alive=edge_alive,
        worker_requests=worker_requests,
    )

    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    log("RESULT", f"可用出口 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
    log("WEBSITE", f"生成 {_display_path(data_path)}")
    log("WEBSITE", f"生成 {_display_path(html_path)}")
    log("WEBSITE", f"生成 {_display_path(nodes_path)}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
