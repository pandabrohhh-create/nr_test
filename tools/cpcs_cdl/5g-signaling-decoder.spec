# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['5G信令解码工具.py'],
    pathex=['.'],
    binaries=[],
    datas=[
        ('../config/access_analysis_rules.json', 'config'),
    ],
    hiddenimports=[
        'frame_detail_cache',
        'project_runtime',
        'access_analysis',
        'access_analysis.models',
        'access_analysis.event_extractor',
        'access_analysis.correlator',
        'access_analysis.flow_rules',
        'access_analysis.analyzer',
        'access_analysis.cause_mapper',
        'access_analysis.task_coordinator',
        'ui',
        'ui.access_analysis_window',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='CPCS_CDL',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='CPCS_CDL',
)
