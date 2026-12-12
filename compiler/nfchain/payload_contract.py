"""Independent oracles for the NFChain payload programs."""

from .contract import MASK64, OUTPUT_CURSOR, Oracle


PAYLOAD_SIGNATURE_CONTRACT = "nfchain-payload-signature-v1"
PAYLOAD_SIGNATURE_OFFSET = 150
PAYLOAD_SIGNATURE_TOKENS = (b"GET ", b"POST ", b"HTTP/1.1", b"Host:", b"Accept:",
                            b"Content-Type:", b"Cookie:", b"User-Agent:")


def payload_signature(frame):
    payload = frame[PAYLOAD_SIGNATURE_OFFSET:]
    return sum(1 << index for index, token in enumerate(PAYLOAD_SIGNATURE_TOKENS) if token in payload)


class PayloadSignatureOracle(Oracle):
    """Add the payload mask to the stored hash and emit it as unsigned metadata."""

    def _payload_mask(self, frame):
        return payload_signature(frame)

    def step(self, frame):
        result = super().step(frame)
        mask = self._payload_mask(frame)
        update = next(item for item in result["updates"] if item["table"] == "lb_table")
        update["value"][7] = (update["value"][7] + mask) & MASK64
        self._values[update["table"]][update["key"]] = tuple(update["value"])
        output = bytes.fromhex(result["output_hex"])
        result["output_hex"] = (output[:OUTPUT_CURSOR - 4] + mask.to_bytes(4, self._byteorder)
                                + output[OUTPUT_CURSOR:]).hex()
        return result
