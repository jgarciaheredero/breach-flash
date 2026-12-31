"""Collect news leads from the public source list. Never publish unreviewed names."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
import json
import os
from pathlib import Path
import re
import time
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from urllib.parse import urlsplit
import zlib

import feedparser
from cryptography.fernet import Fernet

now = int(time.time())
slot = now // 300
vault = Fernet(os.environ['RADAR_SEAL'].strip().encode())
sources = json.loads(Path('feeds.json').read_text(encoding='utf8'))
recent = now - 36 * 3600
history = Path('inbox.bin')
previous = json.loads(zlib.decompress(vault.decrypt(history.read_bytes()))) if history.exists() else {}
items = {r['url']: r for r in previous.get('items', []) if r['ts'] >= recent}
validators = previous.get('validators', {})
due = previous.get('due', {})
priority = {'fast': 1, 'normal': 3, 'slow': 12}
terms = re.compile(r'cyber.?attack|breach|ransom|hack|ddos|phishing|malware|steal|stolen|intrusion|'
                   r'security incident|data (?:leak|theft)|unaut.h?ori[sz]ed|ciberataque|filtraci|'
                   r'cyberangriff|cyberattaque|furto|datalek|vazamento|情報漏|サイバー攻撃|해킹',re.I)


def domain(url):
    try:
        p = urlsplit(url)
        if p.scheme == 'https' and p.hostname and not p.username and not p.port:
            return p.hostname.removeprefix('www.')
    except ValueError:
        pass
    return ''


trusted = {domain(s['web']) for s in sources if s['allowDirect']} - {''}


def clean(text):
    return ' '.join(unescape(re.sub('<[^>]*>', ' ', text)).split())


def read(s):
    url = s['url']
    headers = {'User-Agent':'BreachFlash/1.0 (public news reader)', **validators.get(url, {})}
    try:
        with urlopen(Request(url, headers=headers), timeout=7) as reply:
            body = reply.read(2_000_001)
            if len(body) > 2_000_000 or domain(reply.url) not in {domain(url), domain(s['web'])}:
                return False
            checks = {a:reply.headers[b] for a,b in [('If-None-Match','ETag'),('If-Modified-Since','Last-Modified')]
                      if reply.headers.get(b) and len(reply.headers[b]) <= 200}
        if s['type'] == 'bluesky':
            for post in json.loads(body)['feed'][:25]:
                r = post['post']['record']
                if not terms.search(r.get('text','')):
                    continue
                stamp = int(datetime.fromisoformat(r['createdAt'].replace('Z','+00:00')).timestamp())
                for link in re.findall(r'https://[^"\s]+',json.dumps(r)):
                    keep(link, stamp)
        else:
            doc = feedparser.parse(body)
            if not doc.version:
                return False
            for entry in doc.entries[:40]:
                dt = entry.get('published_parsed') or entry.get('updated_parsed')
                if not dt:
                    continue
                stamp = int(datetime(*dt[:6],tzinfo=timezone.utc).timestamp())
                title, desc = clean(entry.get('title','')), entry.get('summary','')
                if not terms.search(title+' '+desc[:320]):
                    continue
                link = entry.get('link','')
                if s['allowDirect'] and domain(link) in {domain(s['web']), domain(url)}:
                    keep(link, stamp, title, clean(desc))
                for linked in re.findall(r'https://[^\s"<>\x27]+',desc):
                    keep(unescape(linked), stamp)
        validators[url] = checks
        return True
    except HTTPError as exc:
        if exc.code == 304:
            return True
        if exc.code in (429,503):
            value = exc.headers.get('Retry-After','')
            pause = 900
            try:
                pause = int(value) if value.isdigit() else int(parsedate_to_datetime(value).timestamp()) - now
            except (TypeError,ValueError,OverflowError):
                pass
            due[url] = now + max(pause,60)
        return False
    except Exception:
        return False


def keep(url, stamp, title='', desc=''):
    if not recent <= stamp <= now or len(url)>1800 or domain(url) not in trusted or urlsplit(url).path in ('','/'):
        return
    if title or url not in items:
        items[url] = dict(url=url,ts=stamp,title=title[:350],text=desc[:1000])


selected=[]
for tier, period in priority.items():
    for index,s in enumerate(f for f in sources if f['priority']==tier):
        deadline = due.get(s['url'])
        if (deadline is None and slot%period == index%period) or (deadline is not None and deadline <= now):
            selected.append(s)
            due[s['url']]=(slot+((index-slot)%period or period))*300
with ThreadPoolExecutor(20) as pool:
    ok=sum(pool.map(read,selected))
if not ok:
    raise RuntimeError('No sources available. Preserving previous snapshot.')
stamp = datetime.fromtimestamp(now, timezone.utc).isoformat().replace('+00:00','Z')
health = dict(checkedAt=stamp,checked=len(selected),succeeded=ok)
state = dict(health=health,items=sorted(items.values(),key=lambda x:-x['ts'])[:350],due=due,validators=validators)
history.write_bytes(vault.encrypt(zlib.compress(json.dumps(state).encode())))
print(health)
