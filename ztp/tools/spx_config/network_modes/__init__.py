"""Mode registry; routing services are independent of topology/port allocation."""
from .l3evpn import L3EVPN
from .pure_l3 import PureL3

NETWORK_MODES = {mode.name: mode() for mode in (L3EVPN, PureL3)}


def network_mode(name):
    try:
        return NETWORK_MODES[name]
    except (KeyError, TypeError) as error:
        raise ValueError('network_mode 必须为 l3evpn 或 pure_l3') from error
