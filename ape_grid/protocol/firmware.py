"""
Subset of gridplus-sdk/src/constants.ts `getFwVersionConst` output,
frozen for firmware >= 0.15.0 (the modern generic-signing path).

Fields beyond this subset exist in the TS SDK but aren't needed for
ETH personal-sign / EIP-712 / tx signing.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class FirmwareConstants:
    req_max_data_sz: int = 1678
    extra_data_frame_sz: int = 1500
    extra_data_max_frames: int = 1
    var_addr_path_sz_allowed: bool = True
    prehash_allowed: bool = True

    # genericSigning sub-fields
    gs_base_req_sz: int = 1552
    gs_base_data_sz: int = 1519

    # calldata decoder (fw >= 0.15)
    decoder_reserved: int = 2895728
    decoder_max_sz: int = 1024

    @property
    def gs_max_expanded_sz(self) -> int:
        return self.gs_base_data_sz + self.extra_data_max_frames * self.extra_data_frame_sz


FW_DEFAULT = FirmwareConstants()
