"""Optional Streamlit interface. The main app is webapp.py (no dependencies)."""
import io
import zipfile

import streamlit as st

from engine import VERSION, analyze, json_report, markdown_report

st.set_page_config(page_title='FirmwareLens', layout='centered')
st.title('FirmwareLens')
st.write('Upload a firmware dump to see the findings. Everything runs locally.')

firmware = st.file_uploader('Binary dump', type=['bin', 'img', 'rom', 'fw', 'dump'])
with st.expander('Additional files (optional)'):
    boot = st.file_uploader('Boot log', type=['txt', 'log'])
    source = st.file_uploader('Decompiled C', type=['c', 'txt'])

if st.button('Analyze firmware', disabled=firmware is None):
    try:
        data = firmware.getvalue()
        if len(data) > 512 * 1024 * 1024:
            raise ValueError('Firmware exceeds the 512 MiB limit.')
        log = boot.getvalue().decode('utf-8', 'replace') if boot else None
        code = source.getvalue().decode('utf-8', 'replace') if source else None
        with st.spinner('Analyzing file...'):
            st.session_state['result'] = analyze(data, firmware.name, log, code)
    except (ValueError, MemoryError, RuntimeError) as exc:
        st.error(str(exc))

r = st.session_state.get('result')
if r:
    st.divider()
    st.header('Results')
    st.write(r['image']['filename'])
    st.caption('SHA-256: ' + r['image']['sha256'])
    verified = sum(x['signature_status'] == 'verified'
                   for fit in r['fit']['fit_images'] for x in fit['images'])
    st.write(f"Image: {r['image']['size_mib']} MiB | Verified FIT signatures: {verified} | "
             f"JFFS2 nodes: {r['jffs2']['node_total']} | "
             f"Obsolete valid records: {r['jffs2']['crc_valid_obsolete_data_records']}")

    md = markdown_report(r)
    js = json_report(r)
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('findings_report.md', md)
        z.writestr('results.json', js)
        z.writestr('README.txt', 'FirmwareLens ' + VERSION + ': metadata-only results.\n')
    a, b, c = st.columns(3)
    a.download_button('Report', md, 'firmware_findings.md', 'text/markdown')
    b.download_button('JSON', js, 'firmware_results.json', 'application/json')
    c.download_button('ZIP', output.getvalue(), 'FirmwareLens_Report.zip', 'application/zip')

    st.subheader('Findings')
    if not r['findings']:
        st.write('No findings detected. This does not mean the image is secure.')
    for i, f in enumerate(r['findings']):
        with st.expander(f['title'] + ' — ' + f['status'].replace('_', ' '), expanded=i == 0):
            st.write('**Evidence:** ' + f['evidence'])
            st.write('**Meaning:** ' + f['interpretation'])
            st.write('**Next step:** ' + f['next_step'])

    with st.expander('Partitions'):
        st.write(r['image']['partition_source_note'])
        st.dataframe(r['partitions'], use_container_width=True, hide_index=True)
    with st.expander('Detected formats'):
        st.dataframe(r['magic'], use_container_width=True, hide_index=True)
    with st.expander('FIT images and public keys'):
        st.json(r['fit'])
    with st.expander('JFFS2 data'):
        st.write('Nodes:', r['jffs2']['node_total'], '| CRC valid:', r['jffs2']['crc_valid_count'])
        st.dataframe(r['jffs2']['node_counts'], use_container_width=True, hide_index=True)
        st.write('File metadata')
        st.dataframe(r['jffs2']['files'], use_container_width=True, hide_index=True)
        st.write('Older directory entries:', ', '.join(r['jffs2']['historical_names']) or 'None')
    with st.expander('Boot log and decompiled code'):
        st.json({'bootlog': r['bootlog'], 'decompiled': r['decompiled']})
    with st.expander('Limitations'):
        for item in r['limitations']:
            st.write(item)

st.caption('Local, read-only analysis. Results are not proof of an exploitable vulnerability.')
