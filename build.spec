# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

a = Analysis(
    ['UI.py'],
    pathex=[],
    binaries=[],
    datas=[
        # 包含 matplotlib 数据文件
        ('C:/Python39/Lib/site-packages/matplotlib/mpl-data', 'matplotlib/mpl-data'),
        # 包含 scapy 数据文件（如果需要）
        ('C:/Python39/Lib/site-packages/scapy', 'scapy'),
    ],
    hiddenimports=[
        'scapy.all',
        'scapy.layers.inet',
        'scapy.utils',
        'matplotlib.backends.backend_tkagg',
        'matplotlib.backends.backend_agg',
        'PIL._tkinter_finder',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='UI',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # 关键：不显示控制台
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
