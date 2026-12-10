"""Fault API isolation, input validation and cancellation."""
from ragger.backend.speculos import SpeculosBackend

from app_client import AppClient, CLA
from test_shrincs import assert_status
from test_signing import DEVICE, FAULT_APP
from test_wallet import PUBLIC_SEED


def test_storage_fault_configuration_is_bounded_and_cancelable():
    with SpeculosBackend(FAULT_APP, DEVICE, args=["--seed", "hex:"+PUBLIC_SEED.hex()]) as backend:
        client = AppClient(backend)
        arm = lambda data: backend.exchange(cla=CLA, ins=0xf9, data=data)
        assert_status(0x6A86, lambda: backend.exchange(cla=CLA, ins=0xf9, p1=1))
        for bad in [b"", b"x", bytes(5), bytes([0,10,0,0,0]), bytes([0,1,0,1,0]),
                    bytes([0,1,0,0,1]), bytes([1,0,0,0,0]), bytes([1,4,0,0,0]),
                    bytes([1,1,2,1,0]), bytes([1,1,0,0,2]), bytes([2,1,0,0,0])]:
            assert_status(0x6A80, lambda: arm(bad))
        for good in [bytes([0,1,0,0,0]), bytes([0,9,0,0,0]),
                     bytes([1,1,0,0,0]), bytes([1,3,2,0,1])]:
            assert arm(good).status == 0x9000
            assert_status(0x6986, lambda: arm(good))
            for ins in [0xf6,0xf7]:
                assert_status(0x6986, lambda: backend.exchange(cla=CLA,ins=ins))
            client.cancel()
        for ins in [0xf6,0xf7]:
            backend.exchange(cla=CLA,ins=ins)
            assert_status(0x6986, lambda: arm(bytes([0,1,0,0,0])))
            client.cancel()
