# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
# The manuals in Mallard (RF-091), opened by Yelp as help:berigna. C holds the es_PE text,
# the fallback without a language tag, as in the desktop entry (ADR-0015); quz is Quechua.
pages = [
  'index',
  'instalacion',
  'ventana-principal',
  'desde-archivos',
  'idiomas',
  'firmar-un-pdf',
  'niveles-de-firma',
  'firma-visible',
  'firmar-otros-archivos',
  'firma-por-lotes',
  'verificacion-de-firmas',
  'historial',
  'preferencias',
  'algoritmo-de-hash',
  'autoridad-de-sellado-de-tiempo',
  'tiempo-de-espera',
  'proxy',
  'lista-de-confianza',
  'diagnostico-del-lector',
  'problemas-frecuentes',
  'privacidad',
]
# The administration manual, in es_PE only (ADR-0015). Yelp also shows it in Quechua, from C.
admin_pages = [
  'administracion',
  'administracion-despliegue',
  'administracion-configuracion',
  'administracion-claves',
  'administracion-confianza',
  'administracion-red',
  'administracion-datos',
]
foreach language, extra : {'C': ['legal.xml'], 'quz': ['legal.xml', 'aviso.xml']}
  help_dir = get_option('datadir') / 'help' / language / meson.project_name()
  sources = []
  foreach name : extra
    sources += language / name
  endforeach
  foreach page : pages
    sources += language / page + '.page'
  endforeach
  if language == 'C'
    foreach page : admin_pages
      sources += language / page + '.page'
    endforeach
  endif
  install_data(sources, install_dir: help_dir)
  install_data(
    meson.project_source_root() / 'data' / 'brand' / 'berigna-isologo-horizontal-color.svg',
    install_dir: help_dir / 'figures',
  )
endforeach

yelp_check = find_program('yelp-check', required: false)
if yelp_check.found()
  foreach language : ['C', 'quz']
    test('help-' + language, yelp_check, args: ['validate', meson.current_source_dir() / language])
  endforeach
endif
