# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
# The berigna package with its data files (trust anchors, INDECOPI root). Adding a file needs
# "meson setup --reconfigure", since the list is read when configuring.
package_files = run_command(
  python, '-c',
  'import pathlib; print("\\n".join(sorted(str(p) for p in pathlib.Path("berigna").rglob("*") if p.is_file() and "__pycache__" not in p.parts)))',
  check: true,
).stdout().strip().split('\n')

python.install_sources(package_files, preserve_path: true, pure: true)

# The Nautilus extension (RF-070, package berigna-nautilus, BRG-DSP-001 §2): nautilus-python
# looks for extensions in this directory; no Python import path is involved.
install_data(
  'berigna_nautilus.py',
  install_dir: get_option('datadir') / 'nautilus-python' / 'extensions',
)

# Whether the build is official (AM-18, meson option "oficial"); read by berigna.core.build.
configure_file(
  input: '_build.py.in',
  output: '_build.py',
  configuration: {'OFFICIAL': get_option('oficial') ? 'True' : 'False'},
  install: true,
  install_dir: python.get_install_dir(pure: true) / 'berigna',
)
