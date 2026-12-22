# A Lean model of `transmit_collect`

An experiment on one function. `transmit_collect`, in [`src/firmauy/card_reader.py`](../src/firmauy/card_reader.py), sends an APDU and, while the card answers `61 xx`, asks for the rest of the response with GET RESPONSE. Here its contract is written in [Lean 4](https://lean-lang.org), with a proof that a model of the function keeps it whatever the card answers.

None of this is part of the package. Installing firmauy brings neither these files nor Lean, and the test suite runs without them.

## What is proved

The card is any function from the APDUs it has been sent to an answer, so it may announce more data forever, contradict itself or stop halfway. The limit is a parameter, so the theorems hold for any value of `_MAX_RESPONSE_BYTES`, which today is 4096.

The contract has four clauses, and the theorem `contract` says that the model keeps them all:

| Clause | What it says |
|---|---|
| `Bounded` | Termination, with a number. After the first APDU there are at most `limit + 1 - n` GET RESPONSE, where `n` is the size of the first answer, and none if that answer is already too long. |
| `Collects` | Correctness. A response within the limit comes back whole, in order and with the last status word, however the card splits it. |
| `RefusesLong` | A longer response is refused, and nothing is asked after the answer that goes past the limit. |
| `RefusesEmpty` | A GET RESPONSE that brings nothing while the card announces more is refused. |

The rest follows from there:

| Theorem | What it says |
|---|---|
| `Contract.unique` | The contract leaves no result open. Two functions that keep it return the same response for every card, or both refuse. |
| `Contract.length_le` | What comes back never holds more bytes than the limit. |
| `reads_back` | Correctness again, with the chunks as a list: what comes back is the chunks put together. |
| `bound_reached` | The bound cannot be lowered. With the real limit and an empty first answer, there is a card that takes 4097 GET RESPONSE. |

## Whether the contract says enough

A function that does nothing useful can keep a contract that says too little. Three broken readers in the file show what two of the clauses are for. Each one breaks a single clause and keeps the other three:

- `refuseEverything` refuses whatever the card answers. Only correctness rules it out.
- `refusesTheLimit` has `>=` in place of `>` where it looks at the first answer. It ends and it refuses every response past the limit, but also one of exactly the limit. Again, only correctness rules it out.
- `truncates` hands back what it has when a GET RESPONSE brings nothing, as if the response were whole. Termination, correctness and the refusal of long responses let it through, which is why `RefusesEmpty` is a clause of its own.

`Contract.unique` is the general form. With the four clauses, a change that alters the result for any card breaks at least one of them.

## What is assumed

- Every transmit returns an answer. If one raises, `transmit_collect` ends with that exception, and if one never returns, neither does the function. The model has neither case.
- The data is a list of bytes, and SW1 and SW2 are one byte each, as pyscard returns them.
- The model does what the Python code does. It was written by hand from the code, so this is not proved. `test_transmit_collect.py` compares the two, APDU by APDU. With a limit of up to 3 bytes it goes through every sequence of answer sizes that a conversation can have, with up to one byte past the limit in an answer. With the real limit it goes through the responses around it, and through every value of SW1 and of SW2. All of these start with the same five-byte APDU, so it also goes through first APDUs of every length that a short APDU can have, from 4 to 261 bytes, each with every way a conversation can end.

## What is left out

- The other functions that read what the card sends. Their contracts are only in Python, in [`tests/test_tlv_contracts.py`](../tests/test_tlv_contracts.py).
- Whether an answer brings as many bytes as the `61 xx` before it announced. Neither the code nor the model checks it.
- Which APDUs are sent, as a clause. The contract only counts them. The model sends one GET RESPONSE for each answer that announced more, with its `xx` (`sent_eq`), and the comparison holds the code to the same ones.
- Time. The bound is a number of APDUs, not of seconds.

The proofs rest on Lean's kernel and its three standard axioms, which the test checks. The comparison also rests on Lean's interpreter, which is what runs the model.

## Running it

```bash
uv run pytest formal
```

It checks the proofs and compares the model with the code. It needs Lean, in the version that `lean-toolchain` names. [elan](https://github.com/leanprover/elan) reads that file and downloads that version the first time, which takes about 3.3 GB of disk.

[`.github/workflows/formal.yml`](../.github/workflows/formal.yml) does the same whenever `card_reader.py` or this folder changes. If a change to `transmit_collect` makes the comparison fail, the model needs the same change, and Lean then says which proofs no longer hold.
