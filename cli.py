#!/usr/bin/env python3
"""Command-line entry point to generate firmware forensic reports."""
from argparse import ArgumentParser
from pathlib import Path
from engine import analyze, markdown_report, json_report


def main():
    p=ArgumentParser(description='FirmwareLens: offline flash analysis with JSON and Markdown reports')
    p.add_argument('firmware',type=Path,help='path to raw .bin/.img/.dump')
    p.add_argument('--bootlog',type=Path,help='optional serial boot log')
    p.add_argument('--decompiled',type=Path,help='optional Ghidra-style decompiled C')
    p.add_argument('--output',type=Path,default=Path('firmware_report'),help='report directory')
    args=p.parse_args()
    binary=args.firmware.read_bytes()
    log=args.bootlog.read_text(encoding='utf-8',errors='replace') if args.bootlog else None
    code=args.decompiled.read_text(encoding='utf-8',errors='replace') if args.decompiled else None
    print(f'Analyzing {args.firmware} ({len(binary):,} bytes)...')
    result=analyze(binary,args.firmware.name,log,code)
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/'findings_report.md').write_text(markdown_report(result),encoding='utf-8')
    (args.output/'results.json').write_text(json_report(result),encoding='utf-8')
    print('SHA-256:',result['image']['sha256'])
    print('FIT signatures verified:',sum(s['signature_status']=='verified' for x in result['fit']['fit_images'] for s in x['images']))
    print('JFFS2 CRC-valid obsolete records:',result['jffs2']['crc_valid_obsolete_data_records'])
    print('Findings:',len(result['findings']))
    print('Reports:',args.output.resolve())


if __name__=='__main__':
    main()
