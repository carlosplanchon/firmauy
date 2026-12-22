/-!
# A model of `transmit_collect`, and what it does whatever the card answers

`transmitCollect` is `transmit_collect` of `src/firmauy/card_reader.py`, written again in Lean step
by step. The theorems are about this model. That the Python code does the same is not proved, it is
what `test_transmit_collect.py` compares. `README.md` says what this covers and what it leaves out.

The limit is a parameter, so the theorems hold for `_MAX_RESPONSE_BYTES` whatever its value. -/

namespace TransmitCollect

/-! ## The model -/

abbrev Bytes := List UInt8

/-- What the card answers to one APDU: data and a status word. -/
structure Answer where
  data : Bytes
  sw1 : UInt8
  sw2 : UInt8

/-- The status word is `61 xx`, with which the card announces more data. -/
abbrev Answer.more (a : Answer) : Prop := a.sw1 = 0x61

/-- A card is any function from the APDUs it has been sent, the last one first, to its answer. It
may announce more forever or contradict itself. All it has to do is answer, and this is where the
model assumes that every transmit returns. -/
abbrev Card := List Bytes → Answer

/-- Why a response is refused. The Python code raises `RuntimeError`, with a message for each. -/
inductive Refusal where
  | tooLong
  | noData

/-- What a reader does with a card: the response it returns or its refusal, and the APDUs it sent,
the last one first. -/
structure Run where
  outcome : Except Refusal Answer
  sent : List Bytes

/-- `transmitCollect`, or anything that could be written in its place. -/
abbrev Reader := Card → Bytes → Run

def getResponse (le : UInt8) : Bytes := [0x00, 0xC0, 0x00, 0x00, le]

/-- The `while` loop, `last` being the latest answer.

Lean takes a function that calls itself only with a proof that it ends, which is what follows
`termination_by`. Every turn after which the loop goes on has brought at least one byte, so each
time there is less room left under the limit. -/
def loop (limit : Nat) (card : Card) (sent : List Bytes) (buf : Bytes) (last : Answer) : Run :=
  if last.more then
    let sent := getResponse last.sw2 :: sent
    let a := card sent
    if a.data = [] ∧ a.more then ⟨.error .noData, sent⟩
    else if (buf ++ a.data).length > limit then ⟨.error .tooLong, sent⟩
    else loop limit card sent (buf ++ a.data) a
  else ⟨.ok ⟨buf, last.sw1, last.sw2⟩, sent⟩
termination_by if last.more then limit + 1 - buf.length else 0
decreasing_by
  rename_i hmore hdata hlen
  show (if a.more then limit + 1 - (buf ++ a.data).length else 0) < _
  rw [ite_eq_left hmore]
  rw [List.length_append] at hlen ⊢
  split
  · rename_i hagain
    have : 0 < a.data.length := List.length_pos_iff.mpr fun h => hdata ⟨h, hagain⟩
    omega
  · omega

def transmitCollect (limit : Nat) : Reader := fun card apdu =>
  let a := card [apdu]
  if a.data.length > limit then ⟨.error .tooLong, [apdu]⟩
  else loop limit card [apdu] a.data a

/-! ## The contract

It speaks of the conversation that comes from asking for more after every answer, with no end and no
limit. The definitions that describe it depend on the card and on the first APDU, not on the model.
-/

section Conversation
variable (card : Card) (apdu : Bytes)

/-- The APDUs sent by the time answer `k` arrives, the last one first. Answer 0 is the one to
`apdu`, and every GET RESPONSE asks for as many bytes as the answer before it announced. -/
def asked : Nat → List Bytes
  | 0 => [apdu]
  | k + 1 => getResponse (card (asked k)).sw2 :: asked k

def answer (k : Nat) : Answer := card (asked card apdu k)

/-- All the data up to answer `k`, in order. -/
def received : Nat → Bytes
  | 0 => (answer card apdu 0).data
  | k + 1 => received k ++ (answer card apdu (k + 1)).data

/-- Nothing before answer `k` ends the conversation: each answer announces more, brings data unless
it is the first one, and leaves the total within the limit. -/
def Reaches (limit k : Nat) : Prop :=
  ∀ i < k, (answer card apdu i).more ∧ (0 < i → (answer card apdu i).data ≠ []) ∧
    (received card apdu i).length ≤ limit

end Conversation

/-- Termination, with a number. After the first APDU there are at most `limit + 1 - n` GET RESPONSE,
where `n` is how many bytes the first answer brought. Below zero the subtraction gives zero, so
there is none when the first answer is already too long. -/
def Bounded (limit : Nat) (f : Reader) : Prop := ∀ card apdu,
  (f card apdu).sent.length ≤ 1 + (limit + 1 - (card [apdu]).data.length)

/-- Correctness. A response within the limit comes back whole, in order and with the last status
word, however the card splits it. The first chunk and the last one may be empty. -/
def Collects (limit : Nat) (f : Reader) : Prop := ∀ card apdu k,
  Reaches card apdu limit k → ¬(answer card apdu k).more →
  (received card apdu k).length ≤ limit →
  (f card apdu).outcome =
    .ok ⟨received card apdu k, (answer card apdu k).sw1, (answer card apdu k).sw2⟩

/-- Refusal of a response past the limit, with nothing asked after the answer that goes past it. -/
def RefusesLong (limit : Nat) (f : Reader) : Prop := ∀ card apdu k,
  Reaches card apdu limit k → (received card apdu k).length > limit →
  (∃ why, (f card apdu).outcome = .error why) ∧ (f card apdu).sent.length ≤ k + 1

/-- Refusal when a GET RESPONSE brings no data while the card announces more. -/
def RefusesEmpty (limit : Nat) (f : Reader) : Prop := ∀ card apdu k,
  Reaches card apdu limit k → 0 < k → (answer card apdu k).more →
  (answer card apdu k).data = [] → ∃ why, (f card apdu).outcome = .error why

/-- What the docstring of `transmit_collect` promises. -/
structure Contract (limit : Nat) (f : Reader) : Prop where
  bounded : Bounded limit f
  collects : Collects limit f
  refusesLong : RefusesLong limit f
  refusesEmpty : RefusesEmpty limit f

/-! ## Every conversation ends -/

variable {limit : Nat} {card : Card} {apdu : Bytes} {k : Nat} {f g : Reader}

theorem Reaches.zero : Reaches card apdu limit 0 := fun _ hi => absurd hi (Nat.not_lt_zero _)

theorem Reaches.pred (h : Reaches card apdu limit (k + 1)) : Reaches card apdu limit k :=
  fun i hi => h i (Nat.lt_succ_of_lt hi)

/-- Every GET RESPONSE before the last one has brought at least one byte. -/
theorem Reaches.length (h : Reaches card apdu limit (k + 1)) :
    (card [apdu]).data.length + k ≤ (received card apdu k).length := by
  induction k with
  | zero => exact Nat.le_refl _
  | succ k ih =>
    have := ih h.pred
    have := List.length_pos_iff.mpr ((h (k + 1) (Nat.lt_succ_self _)).2.1 (Nat.succ_pos k))
    rw [received, List.length_append]
    omega

theorem Reaches.le (h : Reaches card apdu limit k) :
    k ≤ limit + 1 - (card [apdu]).data.length := by
  cases k with
  | zero => exact Nat.zero_le _
  | succ k =>
    have := h.length
    have := (h k (Nat.lt_succ_self k)).2.2
    omega

/-- The three ways in which a conversation ends at answer `k`. -/
inductive Ends (card : Card) (apdu : Bytes) (limit k : Nat) : Prop where
  | whole (hmore : ¬(answer card apdu k).more) (hlen : (received card apdu k).length ≤ limit)
  | tooLong (hlen : (received card apdu k).length > limit)
  | noData (hk : 0 < k) (hmore : (answer card apdu k).more) (hdata : (answer card apdu k).data = [])

/-- Whatever the card answers, the conversation ends. `Reaches.le` says how soon. -/
theorem ends (limit : Nat) (card : Card) (apdu : Bytes) :
    ∃ k, Reaches card apdu limit k ∧ Ends card apdu limit k :=
  go 0 .zero
where
  go (k : Nat) (h : Reaches card apdu limit k) :
      ∃ k, Reaches card apdu limit k ∧ Ends card apdu limit k :=
    if hlen : (received card apdu k).length > limit then ⟨k, h, .tooLong hlen⟩
    else if hmore : (answer card apdu k).more then
      if hdata : 0 < k ∧ (answer card apdu k).data = [] then ⟨k, h, .noData hdata.1 hmore hdata.2⟩
      else
        have next : Reaches card apdu limit (k + 1) := fun i hi =>
          if hik : i = k then
            hik ▸ ⟨hmore, fun hp hd => hdata ⟨hik ▸ hp, hik ▸ hd⟩, Nat.not_lt.mp hlen⟩
          else h i (by omega)
        go (k + 1) next
    else ⟨k, h, .whole hmore (Nat.not_lt.mp hlen)⟩
  termination_by limit + 1 - k
  decreasing_by
    have := next.le
    omega

/-! ## What the model does, for each of the three ends -/

theorem length_asked : (asked card apdu k).length = k + 1 := by
  induction k with
  | zero => rfl
  | succ k ih => exact congrArg (· + 1) ih

/-- One turn of the loop. -/
theorem loop_more (h : (answer card apdu k).more) :
    loop limit card (asked card apdu k) (received card apdu k) (answer card apdu k) =
      if (answer card apdu (k + 1)).data = [] ∧ (answer card apdu (k + 1)).more then
        ⟨.error .noData, asked card apdu (k + 1)⟩
      else if (received card apdu (k + 1)).length > limit then
        ⟨.error .tooLong, asked card apdu (k + 1)⟩
      else loop limit card (asked card apdu (k + 1)) (received card apdu (k + 1))
        (answer card apdu (k + 1)) := by
  rw [loop, ite_eq_left h]
  rfl

/-- While the conversation goes on, the model is at the loop with all it has received. -/
theorem runs_to (h : Reaches card apdu limit k)
    (hdata : 0 < k → ¬((answer card apdu k).data = [] ∧ (answer card apdu k).more))
    (hlen : (received card apdu k).length ≤ limit) :
    transmitCollect limit card apdu =
      loop limit card (asked card apdu k) (received card apdu k) (answer card apdu k) := by
  induction k with
  | zero => exact ite_eq_right (Nat.not_lt.mpr hlen)
  | succ k ih =>
    obtain ⟨hmore, hk, hkl⟩ := h k (Nat.lt_succ_self k)
    rw [ih h.pred (fun hp hc => hk hp hc.1) hkl, loop_more hmore,
      ite_eq_right (hdata (Nat.succ_pos k)), ite_eq_right (Nat.not_lt.mpr hlen)]

theorem runs_past (h : Reaches card apdu limit (k + 1)) :
    transmitCollect limit card apdu =
      if (answer card apdu (k + 1)).data = [] ∧ (answer card apdu (k + 1)).more then
        ⟨.error .noData, asked card apdu (k + 1)⟩
      else if (received card apdu (k + 1)).length > limit then
        ⟨.error .tooLong, asked card apdu (k + 1)⟩
      else loop limit card (asked card apdu (k + 1)) (received card apdu (k + 1))
        (answer card apdu (k + 1)) := by
  obtain ⟨hmore, hk, hkl⟩ := h k (Nat.lt_succ_self k)
  rw [runs_to h.pred (fun hp hc => hk hp hc.1) hkl, loop_more hmore]

theorem run_whole (h : Reaches card apdu limit k) (hmore : ¬(answer card apdu k).more)
    (hlen : (received card apdu k).length ≤ limit) :
    transmitCollect limit card apdu =
      ⟨.ok ⟨received card apdu k, (answer card apdu k).sw1, (answer card apdu k).sw2⟩,
        asked card apdu k⟩ := by
  rw [runs_to h (fun _ hc => hmore hc.2) hlen, loop, ite_eq_right hmore]

theorem run_tooLong (h : Reaches card apdu limit k)
    (hlen : (received card apdu k).length > limit) :
    transmitCollect limit card apdu = ⟨.error .tooLong, asked card apdu k⟩ := by
  cases k with
  | zero => exact ite_eq_left hlen
  | succ k =>
    have hkl := (h k (Nat.lt_succ_self k)).2.2
    rw [runs_past h, ite_eq_right, ite_eq_left hlen]
    intro hc
    rw [received, hc.1, List.append_nil] at hlen
    omega

theorem run_noData (h : Reaches card apdu limit k) (hk : 0 < k)
    (hmore : (answer card apdu k).more) (hdata : (answer card apdu k).data = []) :
    transmitCollect limit card apdu = ⟨.error .noData, asked card apdu k⟩ := by
  cases k with
  | zero => omega
  | succ k => rw [runs_past h, ite_eq_left ⟨hdata, hmore⟩]

/-- It sends what the conversation asks for up to its end, and nothing else. -/
theorem sent_eq (h : Reaches card apdu limit k) (hend : Ends card apdu limit k) :
    (transmitCollect limit card apdu).sent = asked card apdu k := by
  cases hend with
  | whole hmore hlen => rw [run_whole h hmore hlen]
  | tooLong hlen => rw [run_tooLong h hlen]
  | noData hk hmore hdata => rw [run_noData h hk hmore hdata]

/-! ## The results -/

/-- The model keeps the contract. -/
theorem contract (limit : Nat) : Contract limit (transmitCollect limit) where
  bounded card apdu := by
    obtain ⟨k, h, hend⟩ := ends limit card apdu
    have := h.le
    rw [sent_eq h hend, length_asked]
    omega
  collects card apdu k h hmore hlen := by rw [run_whole h hmore hlen]
  refusesLong card apdu k h hlen := by
    rw [run_tooLong h hlen]
    exact ⟨⟨_, rfl⟩, Nat.le_of_eq length_asked⟩
  refusesEmpty card apdu k h hk hmore hdata := by
    rw [run_noData h hk hmore hdata]
    exact ⟨_, rfl⟩

/-- The contract leaves no result open. Two readers that keep it return the same response for every
card, or both refuse. -/
theorem Contract.unique (hf : Contract limit f) (hg : Contract limit g) (card : Card)
    (apdu : Bytes) : (f card apdu).outcome.toOption = (g card apdu).outcome.toOption := by
  obtain ⟨k, h, hend⟩ := ends limit card apdu
  cases hend with
  | whole hmore hlen => rw [hf.collects _ _ k h hmore hlen, hg.collects _ _ k h hmore hlen]
  | tooLong hlen =>
    obtain ⟨⟨_, hf⟩, _⟩ := hf.refusesLong _ _ k h hlen
    obtain ⟨⟨_, hg⟩, _⟩ := hg.refusesLong _ _ k h hlen
    rw [hf, hg]
    rfl
  | noData hk hmore hdata =>
    obtain ⟨_, hf⟩ := hf.refusesEmpty _ _ k h hk hmore hdata
    obtain ⟨_, hg⟩ := hg.refusesEmpty _ _ k h hk hmore hdata
    rw [hf, hg]
    rfl

/-- What comes back never holds more bytes than the limit. -/
theorem Contract.length_le (hf : Contract limit f) {response : Answer}
    (hr : (f card apdu).outcome = .ok response) : response.data.length ≤ limit := by
  obtain ⟨k, h, hend⟩ := ends limit card apdu
  cases hend with
  | whole hmore hlen =>
    rw [hf.collects _ _ k h hmore hlen] at hr
    cases hr
    exact hlen
  | tooLong hlen =>
    obtain ⟨⟨_, he⟩, _⟩ := hf.refusesLong _ _ k h hlen
    rw [he] at hr
    cases hr
  | noData hk hmore hdata =>
    obtain ⟨_, he⟩ := hf.refusesEmpty _ _ k h hk hmore hdata
    rw [he] at hr
    cases hr

/-- A card that gives these answers in order, whatever it is sent. After the last one it announces
more forever, one byte at a time. -/
def scripted (answers : List Answer) : Card := fun sent =>
  answers.getD (sent.length - 1) ⟨[0], 0x61, 1⟩

theorem answer_scripted (answers : List Answer) :
    answer (scripted answers) apdu k = answers.getD k ⟨[0], 0x61, 1⟩ := by
  rw [answer, scripted, length_asked]
  rfl

theorem received_scripted (answers : List Answer) (hk : k < answers.length) :
    received (scripted answers) apdu k = (answers.take (k + 1)).flatMap Answer.data := by
  induction k with
  | zero =>
    cases answers with
    | nil => cases hk
    | cons a as =>
      rw [received, answer_scripted]
      simp
  | succ k ih =>
    rw [received, ih (by omega), answer_scripted, List.take_add_one (i := k + 1),
      List.flatMap_append]
    simp [hk]

/-- Correctness again, with the chunks as a list. However a response of up to `limit` bytes is
split, what comes back is the chunks put together, as long as none between the first and the last is
empty. -/
theorem reads_back (limit : Nat) (chunks : List Answer) (last : Answer) (apdu : Bytes)
    (hmore : ∀ a ∈ chunks, a.more) (hdata : ∀ a ∈ chunks.tail, a.data ≠ [])
    (hlast : ¬last.more) (hlen : ((chunks ++ [last]).flatMap Answer.data).length ≤ limit) :
    (transmitCollect limit (scripted (chunks ++ [last])) apdu).outcome =
      .ok ⟨(chunks ++ [last]).flatMap Answer.data, last.sw1, last.sw2⟩ := by
  have hrec : ∀ k ≤ chunks.length, received (scripted (chunks ++ [last])) apdu k =
      ((chunks ++ [last]).take (k + 1)).flatMap Answer.data := fun k hk =>
    received_scripted _ (by simp; omega)
  have hanswer : answer (scripted (chunks ++ [last])) apdu chunks.length = last := by
    rw [answer_scripted]
    simp
  have hall : received (scripted (chunks ++ [last])) apdu chunks.length =
      (chunks ++ [last]).flatMap Answer.data := by
    rw [hrec _ (Nat.le_refl _), List.take_of_length_le (by simp)]
  have := (contract limit).collects (scripted (chunks ++ [last])) apdu chunks.length ?_
    (by rwa [hanswer]) (by rwa [hall])
  · rw [this, hall, hanswer]
  · intro i hi
    have hget : answer (scripted (chunks ++ [last])) apdu i = chunks[i] := by
      rw [answer_scripted]
      simp [List.getD, List.getElem?_append_left hi, hi]
    refine ⟨hget ▸ hmore _ (List.getElem_mem hi), fun hp => ?_, ?_⟩
    · rw [hget]
      apply hdata
      cases chunks with
      | nil => cases hi
      | cons c cs =>
        cases i with
        | zero => cases hp
        | succ i => exact List.getElem_mem (l := cs) (by simpa using hi)
    · rw [hrec i (by omega)]
      refine Nat.le_trans ?_ hlen
      conv => rhs; rw [← List.take_append_drop (i + 1) (chunks ++ [last])]
      rw [List.flatMap_append, List.length_append]
      exact Nat.le_add_right _ _

/-- The bound cannot be lowered. For every size of the first answer there is a card that takes all
the GET RESPONSE that `Bounded` allows. -/
theorem bound_reached (limit n : Nat) (hn : n ≤ limit) (apdu : Bytes) :
    ∃ card : Card, (card [apdu]).data.length = n ∧
      (transmitCollect limit card apdu).sent.length = 1 + (limit + 1 - n) := by
  let card := scripted [⟨List.replicate n 0, 0x61, 1⟩]
  have hlen : ∀ k, (received card apdu k).length = n + k := by
    intro k
    induction k with
    | zero => simp [received, card, answer_scripted]
    | succ k ih =>
      rw [received, List.length_append, ih]
      simp [card, answer_scripted]
      omega
  have h : Reaches card apdu limit (limit + 1 - n) := by
    intro i hi
    refine ⟨?_, ?_, by rw [hlen]; omega⟩
    · cases i <;> simp [card, answer_scripted, Answer.more]
    · intro hp
      cases i with
      | zero => cases hp
      | succ i => simp [card, answer_scripted]
  refine ⟨card, by simp [card, scripted], ?_⟩
  rw [run_tooLong h (by rw [hlen]; omega), length_asked]
  omega

/-! ## Readers that break one clause

Each one keeps the other three, so without that clause the contract would let it through. -/

/-- A reader that refuses more than it should, without asking for more than the model does, keeps
every clause but correctness. -/
theorem over_strict (h : ∀ card apdu, f card apdu = transmitCollect limit card apdu ∨
      (∃ why, (f card apdu).outcome = .error why) ∧
        (f card apdu).sent.length ≤ (transmitCollect limit card apdu).sent.length) :
    Bounded limit f ∧ RefusesLong limit f ∧ RefusesEmpty limit f := by
  have model := contract limit
  refine ⟨fun card apdu => ?_, fun card apdu k hk hlen => ?_, fun card apdu k hk hp hm hd => ?_⟩
  · rcases h card apdu with h | ⟨_, h⟩
    · rw [h]
      exact model.bounded card apdu
    · exact Nat.le_trans h (model.bounded card apdu)
  · rcases h card apdu with h | ⟨hr, h⟩
    · rw [h]
      exact model.refusesLong card apdu k hk hlen
    · exact ⟨hr, Nat.le_trans h (model.refusesLong card apdu k hk hlen).2⟩
  · rcases h card apdu with h | ⟨hr, _⟩
    · rw [h]
      exact model.refusesEmpty card apdu k hk hp hm hd
    · exact hr

theorem sent_pos : 0 < (transmitCollect limit card apdu).sent.length := by
  obtain ⟨k, h, hend⟩ := ends limit card apdu
  rw [sent_eq h hend, length_asked]
  exact Nat.succ_pos k

/-- Refuses whatever the card answers. -/
def refuseEverything : Reader := fun _ apdu => ⟨.error .noData, [apdu]⟩

theorem refuseEverything_breaks_only_correctness (limit : Nat) :
    (Bounded limit refuseEverything ∧ RefusesLong limit refuseEverything ∧
      RefusesEmpty limit refuseEverything) ∧ ¬Collects limit refuseEverything := by
  refine ⟨over_strict fun _ _ => .inr ⟨⟨_, rfl⟩, sent_pos⟩, fun h => ?_⟩
  have := h (fun _ => ⟨[], 0x90, 0⟩) [] 0 .zero (by simp [answer, Answer.more]) (Nat.zero_le _)
  cases this

/-- `transmit_collect` with `>=` in place of `>` where it looks at the first answer. -/
def refusesTheLimit (limit : Nat) : Reader := fun card apdu =>
  let a := card [apdu]
  if a.data.length ≥ limit then ⟨.error .tooLong, [apdu]⟩
  else loop limit card [apdu] a.data a

theorem refusesTheLimit_breaks_only_correctness (limit : Nat) :
    (Bounded limit (refusesTheLimit limit) ∧ RefusesLong limit (refusesTheLimit limit) ∧
      RefusesEmpty limit (refusesTheLimit limit)) ∧ ¬Collects limit (refusesTheLimit limit) := by
  refine ⟨over_strict fun card apdu => ?_, fun h => ?_⟩
  · by_cases hlen : (card [apdu]).data.length ≥ limit
    · simp only [refusesTheLimit, ite_eq_left hlen]
      exact .inr ⟨⟨_, rfl⟩, sent_pos⟩
    · simp only [refusesTheLimit, transmitCollect, ite_eq_right hlen]
      exact .inl (ite_eq_right (by omega)).symm
  · have := h (fun _ => ⟨List.replicate limit 0, 0x90, 0⟩) [] 0 .zero
      (by simp [answer, Answer.more]) (by simp [received, answer])
    simp [refusesTheLimit] at this

/-- When a GET RESPONSE brings nothing, hands back what it has as if the response were whole. -/
def truncates (limit : Nat) : Reader := fun card apdu =>
  let run := transmitCollect limit card apdu
  let k := run.sent.length - 1
  match run.outcome with
  | .error .noData =>
    ⟨.ok ⟨received card apdu k, (answer card apdu k).sw1, (answer card apdu k).sw2⟩, run.sent⟩
  | _ => run

theorem truncates_sent :
    (truncates limit card apdu).sent = (transmitCollect limit card apdu).sent := by
  simp only [truncates]
  split <;> rfl

theorem truncates_breaks_only_refusesEmpty (limit : Nat) :
    (Bounded limit (truncates limit) ∧ Collects limit (truncates limit) ∧
      RefusesLong limit (truncates limit)) ∧ ¬RefusesEmpty limit (truncates limit) := by
  refine ⟨⟨fun card apdu => ?_, fun card apdu k h hmore hlen => ?_, fun card apdu k h hlen => ?_⟩,
    fun h => ?_⟩
  · rw [truncates_sent]
    exact (contract limit).bounded card apdu
  · simp only [truncates, run_whole h hmore hlen]
  · refine ⟨⟨.tooLong, by simp only [truncates, run_tooLong h hlen]⟩, ?_⟩
    rw [truncates_sent]
    exact ((contract limit).refusesLong card apdu k h hlen).2
  · have hr : Reaches (fun _ => ⟨[], 0x61, 0⟩) [] limit 1 := by
      intro i hi
      obtain rfl : i = 0 := by omega
      exact ⟨rfl, fun hp => absurd hp (Nat.lt_irrefl 0), Nat.zero_le _⟩
    obtain ⟨_, h⟩ := h _ [] 1 hr Nat.one_pos rfl rfl
    simp only [truncates, run_noData hr Nat.one_pos rfl rfl] at h
    cases h

/-! ## Running the model, for `test_transmit_collect.py`

Each line of the input is a case: the limit, the first APDU and the answers of a scripted card.
Bytes are decimal numbers with commas between them, and an answer ends with its status word. Each
line of the output is what the model returned or why it refused, and the APDUs it sent, the first
one first. -/

def parseNat (s : String) : IO Nat :=
  match s.toNat? with
  | some n => pure n
  | none => throw (.userError s!"not a number: {s}")

def parseBytes (s : String) : IO Bytes :=
  (s.splitOn ",").mapM fun byte => return (← parseNat byte).toUInt8

def parseAnswer (s : String) : IO Answer := do
  match (← parseBytes s).reverse with
  | sw2 :: sw1 :: data => return ⟨data.reverse, sw1, sw2⟩
  | _ => throw (.userError s!"not an answer: {s}")

def showBytes (bytes : Bytes) : String := ",".intercalate (bytes.map toString)

def showOutcome : Except Refusal Answer → String
  | .ok response => showBytes (response.data ++ [response.sw1, response.sw2])
  | .error .tooLong => "tooLong"
  | .error .noData => "noData"

end TransmitCollect

open TransmitCollect in
def main : IO Unit := do
  for line in (← (← IO.getStdin).readToEnd).splitOn "\n" do
    match line.splitOn " " with
    | limit :: apdu :: answers =>
      let card := scripted (← answers.mapM parseAnswer)
      let run := transmitCollect (← parseNat limit) card (← parseBytes apdu)
      IO.println (" ".intercalate (showOutcome run.outcome :: run.sent.reverse.map showBytes))
    | _ => throw (.userError s!"not a case: {line}")
