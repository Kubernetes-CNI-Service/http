"""Deployment target versions, separate from the collected reference version."""

DEFAULT_CUMULUS_VERSION = '5.18.3'
CUMULUS_SERIES = '5.18'
SUPPORTED_CUMULUS_VERSIONS = ('5.18.2', '5.18.3', '5.19.0')


def normalize_cumulus_version(value):
    if value == CUMULUS_SERIES:
        return DEFAULT_CUMULUS_VERSION
    if value == '5.19':
        return '5.19.0'
    if not isinstance(value, str) or value not in SUPPORTED_CUMULUS_VERSIONS:
        raise ValueError('当前生成目标支持 Cumulus 5.18.2 / 5.18.3 / 5.19.0')
    return value


DEFAULT_RA_VERSION = '2.3.2'
RA_24 = '2.4'
DEFAULT_PLATFORM = 'GB300'
DEFAULT_SWITCH_MODEL = 'SN5610'
DEFAULT_TEMPLATE_NAME = 'GB300-2.3.2-L3EVPN-U-IPV4-O-IPV4'
# Each supported combination explicitly selects its implementation assets.
SUPPORTED_TARGETS = tuple(dict(ra_version=ra, platform=DEFAULT_PLATFORM,
    model=DEFAULT_SWITCH_MODEL, cumulus_version=version,
    profile_id=f'ra-{ra}-gb300-sn5610-cl{series}', profile_series='5.18', schema_series=series,
    template='nvue-generated.yaml.j2', template_name=f'GB300-{ra}-L3EVPN-U-IPV4-O-IPV4')
    for ra, versions, series in ((DEFAULT_RA_VERSION, ('5.18.2', '5.18.3'), '5.18'),
                                 (RA_24, ('5.19.0',), '5.19'))
    for version in versions)


def default_cumulus_version(ra_version):
    return '5.19.0' if ra_version == RA_24 else DEFAULT_CUMULUS_VERSION


def resolve_target(ra_version, platform, model, cumulus_version):
    version = normalize_cumulus_version(cumulus_version)
    for target in SUPPORTED_TARGETS:
        if (ra_version, platform, model, version) == tuple(target[k] for k in
                ('ra_version', 'platform', 'model', 'cumulus_version')):
            return dict(target)
    raise ValueError('Unsupported deployment target: RA %s / %s / %s / Cumulus %s. '
        'Supported GB300 / SN5610: RA 2.3.2 with Cumulus 5.18.2 or 5.18.3, RA 2.4 with Cumulus 5.19.0.' %
        (ra_version, platform, model, version))
