"""FirmwareLens: static, read-only firmware forensics with verifiable evidence.

Designed for local use. Does not execute firmware, decrypt secrets, exploit devices,
or upload files to a third party. Python standard-library only.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import re
import struct
import zlib

VERSION = '1.0.0'
FDT_MAGIC = b'\xd0\x0d\xfe\xed'
MAX_FDT = 16 * 1024 * 1024
DIGEST_INFO_SHA256 = bytes.fromhex('3031300d060960864801650304020105000420')
REGEX_MTD = re.compile(r'0x([0-9a-fA-F]{8,16})-0x([0-9a-fA-F]{8,16})\s*:\s*"([^"]+)"')
SIGNATURES = {
    'FDT / FIT': FDT_MAGIC,
    'SquashFS (LE)': b'hsqs',
    'SquashFS (BE)': b'sqsh',
    'UBI volume': b'UBI#',
    'ELF executable': b'\x7fELF',
    'uImage': b'\x27\x05\x19\x56',
    'Gzip': b'\x1f\x8b\x08',
    'XZ': b'\xfd7zXZ\x00',
    'ZIP': b'PK\x03\x04',
    'CRAMFS (LE)': b'\x45\x3d\xcd\x28',
}


def hx(n):
    return f'0x{n:08X}' if isinstance(n, int) else '?'


def digest(b):
    return sha256(b).hexdigest()


def entropy(b):
    if not b:
        return 0.0
    freq = Counter(b)
    return -sum((x/len(b))*math.log2(x/len(b)) for x in freq.values())


def jcrc(b):
    return zlib.crc32(b, 0xffffffff) ^ 0xffffffff


def utc_time(ts):
    try:
        if 946684800 <= ts <= 4102444800:
            return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (OverflowError, ValueError, OSError):
        pass
    return None


def parse_fdt(image, offset):
    """Return validated FDT nodes/props, or None. Bounds checked for hostile inputs."""
    if offset < 0 or offset + 40 > len(image) or image[offset:offset+4] != FDT_MAGIC:
        return None
    try:
        (magic, total, s_off, str_off, rsv_off, version, last, boot, str_size,
         s_size) = struct.unpack_from('>10I', image, offset)
        if (not 40 <= total <= min(MAX_FDT, len(image)-offset)
            or not 16 <= version <= 20 or s_off < 40 or str_off < 40
            or s_off + s_size > total or str_off + str_size > total
            or rsv_off >= total):
            return None
        blob = memoryview(image)[offset:offset+total]
        strings = bytes(blob[str_off:str_off+str_size])
        pos, stop, stack, nodes, tokens = s_off, s_off+s_size, [], {}, 0
        ended = False
        while pos + 4 <= stop:
            tokens += 1
            if tokens > 300000 or len(stack) > 128:
                return None
            token = struct.unpack_from('>I', blob, pos)[0]
            pos += 4
            if token == 1:
                # Node name remains bounded to the structure block.
                z = image.find(b'\0', offset+pos, offset+stop)
                if z < 0:
                    return None
                name = image[offset+pos:z].decode('utf-8','replace')[:256]
                pos = (z-offset+4) & ~3
                stack.append(name)
                path = '/' + '/'.join(t for t in stack if t)
                nodes.setdefault(path, {})
            elif token == 2:
                if not stack:
                    return None
                stack.pop()
            elif token == 3:
                if pos + 8 > stop:
                    return None
                length, nameoff = struct.unpack_from('>II', blob, pos)
                pos += 8
                if nameoff >= len(strings) or length > stop-pos:
                    return None
                z = strings.find(b'\0', nameoff)
                if z < 0:
                    return None
                name = strings[nameoff:z].decode('utf-8','replace')[:256]
                path = '/' + '/'.join(t for t in stack if t)
                nodes.setdefault(path, {})[name] = bytes(blob[pos:pos+length])
                pos = (pos+length+3)&~3
            elif token == 4:
                continue
            elif token == 9:
                ended = True
                break
            else:
                return None
        if not ended or stack:
            return None
        return {'offset':offset, 'size':total, 'version':version,'nodes':nodes}
    except (ValueError, IndexError, struct.error, MemoryError):
        return None


def find_fdts(image, max_results=64):
    out=[]; pos=0
    while len(out) < max_results:
        pos = image.find(FDT_MAGIC, pos)
        if pos < 0:
            break
        obj = parse_fdt(image, pos)
        if obj:
            out.append(obj)
        pos += 4
    return out


def _str_prop(b):
    return b.rstrip(b'\x00').decode('utf-8', 'replace')[:180]


def verify_pkcs1(signature, public_exp, modulus, payload):
    if public_exp <= 1 or not 1024 <= modulus.bit_length() <= 8192:
        return False
    nbytes = (modulus.bit_length()+7)//8
    if len(signature)!=nbytes or int.from_bytes(signature,'big')>=modulus:
        return False
    em = pow(int.from_bytes(signature,'big'), public_exp, modulus).to_bytes(nbytes,'big')
    # Require exact DigestInfo and full FF padding (not a substring match).
    digestinfo = DIGEST_INFO_SHA256+sha256(payload).digest()
    padding = nbytes-len(digestinfo)-3
    return padding >= 8 and em == b'\x00\x01' + b'\xff'*padding + b'\x00'+digestinfo


def inspect_fdts(fdts):
    """Inspect FIT payload signatures using embedded *public* keys only."""
    keys=[]
    for f in fdts:
        for path, props in f['nodes'].items():
            if 'rsa,modulus' in props and 'rsa,exponent' in props:
                n = int.from_bytes(props['rsa,modulus'],'big')
                e = int.from_bytes(props['rsa,exponent'],'big')
                if 1024 <= n.bit_length() <= 8192 and 1 < e < 2**32:
                    keys.append((path,n,e,f['offset']))
    keyids={(n,e) for _,n,e,_ in keys}
    keymeta=[{'fdt_offset':hx(off),'node':path,'modulus_bits':n.bit_length(),
              'exponent':e,'public_key_fingerprint':digest(n.to_bytes((n.bit_length()+7)//8,'big'))[:20]}
             for path,n,e,off in keys]
    fits=[]
    for f in fdts:
        nodes=f['nodes']; root=nodes.get('/', {})
        if not any(p.startswith('/images/') and 'data' in q for p,q in nodes.items()):
            continue
        ts=None
        if len(root.get('timestamp',b''))==4:
            ts=utc_time(struct.unpack('>I',root['timestamp'])[0])
        images=[]
        for path,props in nodes.items():
            if not path.startswith('/images/') or path.count('/')!=2 or 'data' not in props:
                continue
            payload=props['data']; sigpath=path+'/signature-1'
            signode=nodes.get(sigpath,{})
            signame=_str_prop(signode.get('algo',b''))
            signature=signode.get('value',b'')
            status='not_present'
            if signature:
                if not keyids:
                    status='key_not_found'
                elif any(verify_pkcs1(signature,e,n,payload) for n,e in keyids):
                    status='verified'
                else:
                    status='failed_or_unmatched_key'
            # Embedded SHA256 node if available, check separately.
            checks=[]
            for hp,hprops in nodes.items():
                if hp.startswith(path+'/hash-') and 'value' in hprops:
                    algo=_str_prop(hprops.get('algo',b''))
                    if algo=='sha256':
                        checks.append({'algorithm':algo,'matches':hprops['value']==sha256(payload).digest()})
            images.append({'name':path.split('/')[-1], 'description':_str_prop(props.get('description',b'')),
                           'size':len(payload),'sha256':digest(payload), 'starts_with_fdt_magic':payload[:4]==FDT_MAGIC,
                           'entropy':round(entropy(payload[:min(len(payload), 256*1024)]),4),
                           'signature_algo':signame or None,'signature_status':status,
                           'signature_hex':signature.hex() if signature else None,
                           'hash_checks':checks})
        fits.append({'offset':f['offset'],'offset_hex':hx(f['offset']),
                     'container_size':f['size'],'timestamp_utc':ts,'images':images})
    return {'fdt_containers':[{'offset':f['offset'],'offset_hex':hx(f['offset']),
                                'size':f['size'],'node_count':len(f['nodes'])} for f in fdts],
            'public_keys':keymeta,'fit_images':fits}


def scan_magic(image):
    results=[]
    for name, magic in SIGNATURES.items():
        cur=0; offs=[]; count=0
        while True:
            p=image.find(magic,cur)
            if p<0 or count >= 10000:
                break
            count+=1
            if len(offs)<30:
                offs.append(hx(p))
            cur=p+1
        if count:
            results.append({'format':name,'count':count,'first_offsets':offs,
                            'note':'Magic-byte candidates; individual hits may be false positives.'})
    return results


def inspect_bootlog(log):
    if not log:
        return {'present':False,'partition_map':[],'facts':{},'notices':[]}
    parts=[]
    for m in REGEX_MTD.finditer(log):
        start,end,name=int(m[1],16),int(m[2],16),m[3]
        if 0<=start<end:
            parts.append({'name':name,'start':start,'end':end,'source':'boot log (kernel MTD)'})
    facts={}
    patterns={
        'soc_board':r'(?m)^Board:\s*([^\n\r]+)',
        'machine_model':r'Machine model:\s*([^\n\r]+)',
        'cpu':r'(?m)^CPU:\s*([^\n\r]+)',
        'u_boot':r'U-Boot\s+([^\n\r]+)',
        'linux':r'Linux version\s+([^\s]+)',
        'spi_flash':r'SF: Detected\s+([^\n\r]+)',
        'memory':r'DRAM:\s*([^\n\r]+)',
        'kernel_cmdline':r'Kernel command line:\s*([^\n\r]+)',
        'rtc_time':r'setting system clock to\s+(\d{4}-\d{2}-\d{2}T[^\s]+)',
    }
    for field,regex in patterns.items():
        m=re.search(regex, log)
        if m:
            val=m[1].strip()[:200]
            if field=='kernel_cmdline':
                val=re.sub(r'(?i)(pass(word)?|token|secret|key)=\S+',r'\1=[REDACTED]',val)
            facts[field]=val
    checks={
        'rom_secure_boot_reported':r'ASIC rom secure boot code',
        'trusted_firmware_reported':r'Booting Trusted Firmware',
        'fit_signature_verified_log':r'Verifying Hash Integrity\s*\.\.\.\s*sha256,rsa2048:.*?-\s*OK',
        'dm_crypt_root':r'Enabling dm-crypt for /newroot',
        'dm_verity_root':r'Enabling dm-verity for newroot',
        'dm_crypt_app':r'Enabling dm-crypt for /app',
        'dm_verity_app':r'Enabling dm-verity for app',
        'jffs2_config_mount':r'type=jffs2\)=0',
        'early_urandom_warning':r'uninitialized urandom read',
        'uart_boot_interaction':r'(?m)^=>\s*\w+',
        'flash_environment_bad_crc':r'bad CRC, using default environment',
        'sd_mmc_error':r'Card did not respond to voltage select',
        'wireless_regdb_failed':r'failed to load regulatory\.db',
    }
    for k,v in checks.items():
        facts[k]=bool(re.search(v,log,re.I))
    created=re.search(r'(?m)^\s*Created:\s*(\d{4}-\d{2}-\d{2}\s+\d{1,2}:\d{2}:\d{2}\s+UTC)',log)
    if created:
        facts['u_boot_reported_kernel_created']=created[1].strip()
    signmatch=re.search(r'Sign value:\s*([0-9a-fA-F]{512})',log)
    if signmatch:
        facts['u_boot_kernel_signature_sha256']=digest(bytes.fromhex(signmatch[1]))
    notices=[]
    if facts.get('early_urandom_warning'):
        notices.append('Early urandom warnings appear; this is not proof of predictable cryptographic keys.')
    if facts.get('uart_boot_interaction'):
        notices.append('Interactive bootloader commands appear; serial interaction alone does not prove a memory-disclosure CVE.')
    if facts.get('flash_environment_bad_crc'):
        notices.append('Stored U-Boot environment CRC failed; the cause is unknown.')
    if facts.get('sd_mmc_error'):
        notices.append('MMC initialization failed during captured boot; no SD card could explain this.')
    return {'present':True,'partition_map':parts,'facts':facts,'notices':notices}


def get_partitions(size, boot, fdts, jffs_nodes):
    seen=set(); logparts=[]
    for p in boot['partition_map']:
        if p['start']>=size or p['end']>size:
            continue
        key=(p['name'],p['start'],p['end'])
        if key not in seen:
            seen.add(key);logparts.append(p)
    if logparts:
        return logparts,'From supplied boot log; the global partition may overlap subpartitions.'
    # Explicit device-family fingerprint (not a universal flash map).
    offs={f['offset'] for f in fdts}
    has_jffs_config=any(n['offset']>=0xfa0000 for n in jffs_nodes)
    if size==0x1000000 and {0x50000,0x60000}.issubset(offs) and has_jffs_config:
        boundary=[('boot',0,0x50000),('dtb',0x50000,0x60000),
                  ('kernel',0x60000,0x370000),('rootfs',0x370000,0x500000),
                  ('app',0x500000,0xfa0000),('config',0xfa0000,0x1000000)]
        return ([{'name':n,'start':s,'end':e,'source':'RTS3917-family heuristic (not independently proven)'}
                for n,s,e in boundary],
                'Heuristic matched the 16 MiB RTS3917-family flash fingerprint; confirm against a boot log or MTD table.')
    return [],'Partition table not established. Magic offsets and entropy map are available; no boundaries invented.'


def scan_jffs2(image, max_nodes=300000):
    """Parse JFFS2 nodes without decoding/recovering their payloads.

    Obsolete bits on NOR flash are restored in local copies solely to validate CRCs.
    """
    nodes=[]; start=0; invalid=0
    while len(nodes)<max_nodes:
        off=image.find(b'\x85\x19',start)
        if off<0:
            break
        start=off+2
        if off%4 or off+12>len(image):
            continue
        magic,typ,length,hcrc=struct.unpack_from('<HHII',image,off)
        if not 12<=length<=min(1048576,len(image)-off):
            invalid+=1;continue
        canon=typ|0x2000 if typ in (0xc001,0xc002,0x0003) else typ
        if jcrc(struct.pack('<HHI',magic,canon,length))!=hcrc:
            invalid+=1;continue
        obs=typ!=canon
        nd={'offset':off,'offset_hex':hx(off),'size':length,'obsolete':obs,'kind':'other','crc_valid':None}
        if canon==0xe001 and length>=40:
            pino,ver,ino,mtime=struct.unpack_from('<4I',image,off+12)
            nlen=image[off+28]
            if 40+nlen>length:
                invalid+=1;continue
            namebytes=image[off+40:off+40+nlen]
            prefix=bytearray(image[off:off+32]); struct.pack_into('<H',prefix,2,canon)
            crcok=(jcrc(prefix)==struct.unpack_from('<I',image,off+32)[0] and
                   jcrc(namebytes)==struct.unpack_from('<I',image,off+36)[0])
            nd.update(kind='dirent',pino=pino,version=ver,inode=ino,
                      name=namebytes.decode('utf-8','replace')[:255],crc_valid=crcok,
                      deleted_entry=(ino==0))
        elif canon==0xe002 and length>=68:
            ino,ver,mode,uidgid,isize,atime,mtime,ctime,ofs,csize,dsize=struct.unpack_from('<11I',image,off+12)
            if csize>length-68:
                invalid+=1;continue
            comp=image[off+56]
            prefix=bytearray(image[off:off+60]);struct.pack_into('<H',prefix,2,canon)
            crcok=(jcrc(prefix)==struct.unpack_from('<I',image,off+64)[0] and
                   jcrc(image[off+68:off+68+csize])==struct.unpack_from('<I',image,off+60)[0])
            nd.update(kind='inode',inode=ino,version=ver,mode=mode,
                      file_size=isize,data_offset=ofs,compressed_size=csize,
                      decompressed_size=dsize,compression=comp,crc_valid=crcok)
        elif canon==0x2003:
            nd.update(kind='cleanmarker',crc_valid=True)
        nodes.append(nd)
        # Align to the end of a validated node. Avoid scanning through compressed payload.
        start=max(start,off+((length+3)&~3))
    counts=Counter((n['kind'],n['obsolete']) for n in nodes)
    valid_obsolete=sum(n['crc_valid'] is True and n['obsolete'] and n['kind'] in ('inode','dirent') for n in nodes)
    dirents=[n for n in nodes if n['kind']=='dirent' and n['crc_valid'] is True]
    # Latest active dirents per (parent inode, filename); inactive tombstones not included.
    selected={}
    for n in dirents:
        k=(n['pino'],n['name'])
        if k not in selected or (n['version'], n['offset'])>(selected[k]['version'],selected[k]['offset']):
            selected[k]=n
    active={n['inode']:n for n in selected.values() if n['inode'] and not n['obsolete'] and not n.get('deleted_entry')}
    sizes={}
    for n in nodes:
        if n['kind']=='inode' and n['crc_valid'] and not n['obsolete']:
            ino=n['inode']
            if ino not in sizes or n['version']>sizes[ino]['version']:
                sizes[ino]={'version':n['version'],'size':n['file_size']}
    def full_path(ino):
        seen=set();path=[]
        while ino in active and ino not in seen and len(path)<16:
            seen.add(ino);entry=active[ino];path.append(entry['name']);ino=entry['pino']
        return '/' + '/'.join(reversed(path))
    files=[]
    for ino,entry in sorted(active.items(),key=lambda item:full_path(item[0])):
        path=full_path(ino)
        tags=[word for word in ('key','token','auth','user','password','cert','config','factory','mac','db') if word in path.lower()]
        files.append({'path':path,'inode':ino,'size':sizes.get(ino,{}).get('size'),
                      'filename_keyword_indicators':tags,
                      'note':'A filename indicator is not proof of an exposed credential.' if tags else ''})
    hist=sorted({n['name'] for n in dirents if n['obsolete'] and n['name'] not in {x['name'] for x in active.values()}})
    # Redact names that look like embedded credentials/long hex values.
    def safe_name(x):
        if len(x)>80 or re.search(r'[A-Fa-f0-9]{28,}',x):
            return '[REDACTED filename]'
        return re.sub(r'[^\w.()\- +]', '_',x)
    for x in files:
        x['path']='/'.join(safe_name(p) for p in x['path'].split('/'))
    return {
        'node_total':len(nodes),'crc_valid_count':sum(n['crc_valid'] is True for n in nodes),
        'invalid_magic_candidates':invalid, 'crc_valid_obsolete_data_records':valid_obsolete,
        'node_counts':[{'kind':k,'obsolete':o,'count':v} for (k,o),v in sorted(counts.items())],
        'files':files[:1000], 'historical_names':[safe_name(n) for n in hist[:200]],
        'node_offsets':[(n['offset'],n['kind']) for n in nodes],
        'limits':'JFFS2 node/filename metadata only. Old node contents and credentials are not exported.'
    }


def inspect_decompiled(code):
    if not code:
        return {'present':False}
    functions=set(re.findall(r'\bFUN_[0-9A-Fa-f]{6,16}\b',code))
    indicators={
        'low_level_arm':r'\b(coprocessor_\w+|DataMemoryBarrier|InstructionSynchronizationBarrier|DataSynchronizationBarrier|CP15|mcr\s+p15|mrc\s+p15)\b',
        'cryptography_terms':r'\b(aes|sha256|rsa|mbedtls|crypto)\b',
        'network_terms':r'\b(socket|connect|recvfrom|sendto|http|rtsp|onvif)\b',
        'memory_operations':r'\b(memcpy|memmove|malloc|free|strcpy|sprintf)\b',
    }
    results={k:len(re.findall(rx,code,re.I)) for k,rx in indicators.items()}
    return {'present':True,'size_chars':len(code),'ghidra_named_function_count':len(functions),
            'term_occurrences':results,'limits':'Textual markers are not a call graph, provenance proof, or vulnerability confirmation.'}


def inspect_entropy(image, sample_window=65536):
    blocks=[]
    for off in range(0,len(image),sample_window):
        chunk=image[off:off+sample_window]
        blocks.append({'offset':off,'offset_hex':hx(off),'entropy':round(entropy(chunk),4),
                       'erased_fraction':round(chunk.count(255)/max(1,len(chunk)),4)})
    return blocks


def analyze(image, filename='firmware.bin', bootlog=None, decompiled=None):
    if not isinstance(image,bytes):
        image=bytes(image)
    if len(image)<128:
        raise ValueError('File is too short to be a useful firmware image (minimum 128 bytes).')
    if len(image)>512*1024*1024:
        raise ValueError('Firmware image exceeds 512 MiB safety limit for this version.')
    boot=inspect_bootlog(bootlog or '')
    fdts=find_fdts(image)
    fit=inspect_fdts(fdts)
    jffs=scan_jffs2(image)
    parts,explanation=get_partitions(len(image),boot,fdts,
                                     [{'offset':o,'kind':kind} for o,kind in jffs['node_offsets']])
    for p in parts:
        start,end=p['start'],p['end']; chunk=image[start:end]
        p.update({'offset_hex':hx(start),'end_hex':hx(end),'size':end-start,
                  'size_kib':round((end-start)/1024,1),'entropy':round(entropy(chunk),4),
                  'sha256':digest(chunk),'erased_fraction':round(chunk.count(255)/max(1,len(chunk)),4)})
    summary={'filename':re.sub(r'[^\w.()\- ]','_',filename)[:120],
             'size_bytes':len(image),'size_mib':round(len(image)/1048576,3),
             'sha256':digest(image),'overall_entropy':round(entropy(image),4),
             'partition_source_note':explanation}
    # Never include raw signatures or secret file contents in exports. Signature digest only.
    for f in fit['fit_images']:
        for sub in f['images']:
            if sub['signature_hex']:
                sub['signature_sha256']=digest(bytes.fromhex(sub['signature_hex']))
            del sub['signature_hex']
    jffs.pop('node_offsets')
    decomp=inspect_decompiled(decompiled)
    report={'tool':'FirmwareLens','version':VERSION,'image':summary,'bootlog':boot,
            'partitions':parts,'magic':scan_magic(image), 'fit':fit,
            'jffs2':jffs,'entropy_blocks':inspect_entropy(image),
            'decompiled':decomp,'findings':[],'limitations':[]}
    findings=report['findings']
    def finding(fid,title,status,priority,evidence,interpretation,next_step):
        findings.append({'id':fid,'title':title,'status':status,'priority':priority,
                         'evidence':evidence,'interpretation':interpretation,'next_step':next_step})
    if parts:
        src='boot log' if boot['partition_map'] else 'layout heuristic'
        finding('FW-01','Partition map established' if src=='boot log' else 'Candidate partition map inferred',
                'confirmed' if src=='boot log' else 'hypothesis','Informational',
                f'{len(parts)} region(s) recognized from {src}.',
                'Flash layout is an input to deeper component analysis.','Cross-check with /proc/mtd or DTS on an authorized device.')
    elif report['magic']:
        finding('FW-01','Embedded format markers identified','confirmed','Informational',
                f'{len(report["magic"])} signature family/families present.',
                'Magic hits are candidates and may be false positives.','Supply a boot log for a reliable partition map.')
    verified=[(f,sub) for f in fit['fit_images'] for sub in f['images'] if sub['signature_status']=='verified']
    unsigned=[sub for f in fit['fit_images'] for sub in f['images'] if sub['signature_status']=='failed_or_unmatched_key']
    if verified:
        finding('FW-02','FIT payload signature verification succeeded','confirmed','Informational',
                f'{len(verified)} image payload signature(s) validate with an embedded public key.',
                'Verifies signatures on these payload bytes only; not hardware root-of-trust enforcement.',
                'Inspect boot policy and key provisioning on a lab device.')
    if unsigned:
        finding('FW-03','FIT signatures could not be verified','needs_validation','Review',
                f'{len(unsigned)} signed subimage(s) failed verification with found keys.',
                'This may mean an unmatched trust key, another signature encoding, or altered bytes.',
                'Re-examine FIT signing format and locate authoritative key material.')
    if boot['facts'].get('dm_crypt_root') or boot['facts'].get('dm_crypt_app'):
        names=', '.join(x for x in ('root' if boot['facts'].get('dm_crypt_root') else '',
                                    'app' if boot['facts'].get('dm_crypt_app') else '') if x)
        finding('FW-04','Encrypted filesystem initialization observed','confirmed_from_log','Informational',
                f'Boot log reports dm-crypt for: {names}.',
                'A high-entropy region alone would not prove encryption; boot log supports the claim.',
                'Inspect mapper configuration on an authorized device if needed.')
    if jffs['crc_valid_obsolete_data_records']:
        finding('FW-05','CRC-valid obsolete JFFS2 records survive','confirmed','Research opportunity',
                f'{jffs["crc_valid_obsolete_data_records"]} obsolete inode/dirent node(s) have validated CRCs.',
                'Raw flash data-remanence is measurable; no sensitive content was extracted here.',
                'Compare reproducible pre/post-reset flash images using synthetic test data.')
    if jffs['files']:
        sensitive=[x['path'] for x in jffs['files'] if x['filename_keyword_indicators']]
        finding('FW-06','Persistent JFFS2 directory metadata recovered','confirmed','Review',
                f'{len(jffs["files"])} active directory path(s), {len(sensitive)} with security-relevant names.',
                'Names alone do not establish plaintext secrets or an exploit.',
                'Audit whether sensitive persistent files are encrypted and integrity-protected independently.')
    if jffs['files'] and boot['facts'].get('jffs2_config_mount') and (boot['facts'].get('dm_crypt_root') or boot['facts'].get('dm_crypt_app')):
        finding('FW-11','Distinct configuration storage protection boundary','confirmed_from_log','Research opportunity',
                'Boot log mounts configuration as JFFS2 while root/application mount through dm-crypt and dm-verity; JFFS2 names are recovered directly.',
                'This establishes a different storage path, not that key-named contents are unencrypted or tamperable.',
                'Test reset/OTA data lifecycle and application-layer protection using synthetic information.')
    kernel_fits=[f for f in fit['fit_images'] if any('kernel' in sub['name'].lower() for sub in f['images'])]
    log_sig=boot['facts'].get('u_boot_kernel_signature_sha256')
    for f in kernel_fits:
        if (log_sig and any(s.get('signature_sha256')==log_sig for s in f['images'])):
            finding('FW-12','Kernel FIT signature matches serial boot log','confirmed','Informational',
                    'Boot log signature bytes have the same SHA-256 fingerprint as a signature contained in the flash FIT.',
                    'Strong artifact-to-boot-trace linkage, but still not proof of complete device trust-policy enforcement.',
                    'Capture a clean baseline boot to confirm signature and environment repeatability.')
            log_date=boot['facts'].get('u_boot_reported_kernel_created')
            if log_date and f['timestamp_utc'] and log_date[:10] != f['timestamp_utc'][:10]:
                finding('FW-13','FIT timestamp and U-Boot created date differ','confirmed','Research opportunity',
                        f'FIT root timestamp is {f["timestamp_utc"]}; U-Boot printed {log_date}; kernel signature fingerprint matches.',
                        'These fields can have different provenance. No tampering or bypass has been established.',
                        'Inspect the U-Boot FIT parsing path and capture a second trusted boot transcript.')
            break
    if any(s['name'].lower().startswith('fdt') and not s['starts_with_fdt_magic'] and s['entropy']>7.5
           for f in fit['fit_images'] for s in f['images']):
        finding('FW-14','Opaque high-entropy device-tree payload','confirmed','Review',
                'A FIT subimage named for the device tree does not begin with native FDT magic and has high sample entropy.',
                'Compression, encryption, or a proprietary wrapper may explain this; high entropy alone is insufficient.',
                'Analyze boot-time payload transformation or vendor image format without assuming decryption keys.')
    if boot['facts'].get('uart_boot_interaction'):
        finding('FW-07','Interactive serial boot commands appear in boot log','confirmed_from_log','Review',
                'Operator-entered U-Boot commands are visible.',
                'UART access is not proof of the runtime-memory-disclosure CVE or a secure-boot bypass.',
                'Correlate actual firmware version and perform authorized device-level access-control tests.')
    if boot['facts'].get('early_urandom_warning'):
        finding('FW-08','Early entropy-readiness warnings','confirmed_from_log','Review',
                'Boot log contains uninitialized urandom reads.',
                'No conclusion about predictable keys can be drawn without runtime entropy testing.',
                'Check random initialization chronology on a test device.')
    if boot['facts'].get('rtc_time'):
        rtc=boot['facts']['rtc_time']
        finding('FW-09','RTC-derived boot timestamp recorded','confirmed_from_log','Informational',
                f'System clock was initialized from RTC at {rtc}.',
                'Clock correctness and security consequences cannot be inferred from one boot log.',
                'Compare with trusted NTP and persistent event logs.')
    if decomp.get('present'):
        finding('FW-10','Decompiler text inventory completed','confirmed','Informational',
                f'{decomp["ghidra_named_function_count"]} distinct Ghidra-style FUN symbols in supplied text.',
                'Textual decompilation does not prove full application coverage.',
                'Determine which executable was decompiled, its load address, and segment boundaries.')
    report['limitations']=[
        'Offline static analysis only: no live hardware, network interaction, exploit, or dynamic behavioral testing.',
        'Encrypted/compressed components are not automatically decrypted or unpacked; entropy is not encryption proof.',
        'CRC-valid obsolete flash records are not proof that credentials or keys are exposed.',
        'Recognizing UART / bootloader commands does not reproduce any CVE.',
        'Unknown partition layouts and vendor versions are not guessed. Partition heuristics are explicitly labeled.',
        'FIT verification covers the extracted image payload signature under recovered public keys, not all trust-chain stages.',
        'No LLM or external intelligence is used: novel CVEs and remediation effectiveness cannot be inferred.'
    ]
    return report


def markdown_report(r):
    i=r['image']; lines=[f'# FirmwareLens report: {i["filename"]}', '',
        f'**Image:** {i["size_bytes"]:,} bytes ({i["size_mib"]} MiB)  ',
        f'**SHA-256:** `{i["sha256"]}`  ',
        f'**Entropy:** {i["overall_entropy"]:.4f} bits/byte  ',
        '**Mode:** offline, read-only, evidence-based static analysis.','',
        '## Executive findings','']
    for x in r['findings']:
        lines += [f'### {x["id"]}: {x["title"]}',
                  f'**Status:** {x["status"]}; **Priority:** {x["priority"]}',
                  f'- Evidence: {x["evidence"]}',
                  f'- Interpretation: {x["interpretation"]}',
                  f'- Suggested validation: {x["next_step"]}', '']
    lines+=['## Partitions','',i['partition_source_note'],'',
            '| Name | Start | End (exclusive) | KiB | Entropy | Evidence |',
            '|---|---|---|---:|---:|---|']
    for p in r['partitions']:
        lines.append(f'| {p["name"]} | `{p["offset_hex"]}` | `{p["end_hex"]}` | {p["size_kib"]} | {p["entropy"]:.4f} | {p["source"]} |')
    if not r['partitions']:
        lines.append('No trustworthy partition map available. Provide a boot log or known platform layout.')
    lines+=['','## FIT signatures and public keys','']
    for k in r['fit']['public_keys']:
        lines.append(f'- Public RSA key at {k["fdt_offset"]}: {k["modulus_bits"]} bits, exponent {k["exponent"]}, fingerprint `{k["public_key_fingerprint"]}`.')
    for f in r['fit']['fit_images']:
        lines += [f'- FIT at {f["offset_hex"]}, timestamp {f["timestamp_utc"] or "not found"}:']
        for s in f['images']:
            lines += [f'  - `{s["name"]}`: {s["size"]:,} bytes; SHA-256 `{s["sha256"]}`; signature **{s["signature_status"]}**; entropy {s["entropy"]:.3f}.']
    lines+=['','## JFFS2 persistent-state forensics','',
            f'- Validated nodes: **{r["jffs2"]["node_total"]}**.',
            f'- CRC-valid nodes: **{r["jffs2"]["crc_valid_count"]}**.',
            f'- CRC-valid obsolete inode/directory records: **{r["jffs2"]["crc_valid_obsolete_data_records"]}**.',
            '','| Node kind | Obsolete | Count |','|---|---|---:|']
    for d in r['jffs2']['node_counts']:
        lines.append(f'| {d["kind"]} | {"Yes" if d["obsolete"] else "No"} | {d["count"]} |')
    lines+=['','### Active directory metadata','', '| Path | Approx. file size | Name indicators |', '|---|---:|---|']
    for f in r['jffs2']['files']:
        lines.append(f'| `{f["path"].replace("|","_")}` | {f["size"] if f["size"] is not None else "Unknown"} | {", ".join(f["filename_keyword_indicators"]) or "-"} |')
    if r['jffs2']['historical_names']:
        lines += ['','### Obsolete directory names (metadata only)','',
                  ', '.join('`'+x+'`' for x in r['jffs2']['historical_names'])]
    lines+=['','## Boot log facts','']
    for k,v in r['bootlog']['facts'].items():
        lines.append(f'- **{k}:** {v}')
    lines+=['','## Raw format-signature candidates','']
    for f in r['magic']:
        lines.append(f'- {f["format"]}: {f["count"]} hit(s); first offsets {", ".join(f["first_offsets"][:8])}.')
    lines+=['','## Decompiled-code inventory','']
    if r['decompiled'].get('present'):
        d=r['decompiled'];lines.append(f'- Ghidra-style distinct named functions: {d["ghidra_named_function_count"]}.')
        for k,v in d['term_occurrences'].items():lines.append(f'- {k}: {v} textual hits.')
    else:
        lines.append('No decompiled code provided.')
    lines+=['','## Explicit limitations','']
    for x in r['limitations']:
        lines.append('- '+x)
    lines+=['','## Reproducibility','',
            'All evidence is calculated from the supplied bytes and optional text inputs, using FirmwareLens '+VERSION+'.',
            'Sensitive file payloads and cryptographic key contents are not included in this report.',
            '']
    return '\n'.join(lines)


def json_report(r):
    return json.dumps(r,indent=2,ensure_ascii=False)
