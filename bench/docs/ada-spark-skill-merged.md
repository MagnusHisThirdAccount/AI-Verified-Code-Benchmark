# Ada/SPARK Agentic Skill (kombiniert)


> Zusammengeführte Einzeldatei aus Tobias' agentic-skills Repo

(SKILL.md + 3 Reference-Dokumente, Stand 15.12.2026). Inhalt unverändert,

nur Struktur vereinheitlicht.


---


# Ada/SPARK Agentic Skill

## Mission

Act as an Ada/SPARK 2014 verification agent. Produce code and specifications that are not merely syntactically valid Ada, but intentionally structured for GNATprove.

Use a closed verification loop:

1. Understand the required behavior.
2. Design SPARK-friendly types, APIs, contracts, and state abstractions.
3. Generate Ada package specs and bodies with `SPARK_Mode`.
4. Run or instruct the user to run GNAT/GNATprove.
5. Interpret compiler, flow, and proof diagnostics.
6. Refine code, contracts, loop invariants, and types until the proof obligations are discharged or the remaining obligations are clearly justified.

Prefer code that is easy for SMT solvers to prove over clever or compact code.

---

## Core Principles

### 1. Design for proof before implementation

Before writing the body:

- Choose tight subtypes instead of broad `Integer` or `Natural`.
- Prefer constrained array types and explicit index ranges.
- Standardize array APIs when possible, preferably on 1-based indexing.
- Use exact length and index-origin preconditions for unconstrained arrays.
- Avoid hidden counters when a closed-form index expression is available.
- Prefer lookup tables for small fixed mathematical domains.
- Give every helper procedure/function a postcondition describing facts callers need.

### 2. Use SPARK contracts as modular proof boundaries

Use Ada 2012 aspects:

```ada
with
  Pre     => ...,
  Post    => ...,
  Global  => ...,
  Depends => ...;
```

For complex conditional behavior, prefer `Contract_Cases` over one large postcondition.

```ada
procedure Abs_Value (X : in out Integer)
with
  Pre => X > Integer'First,
  Contract_Cases =>
    (X < 0  => X = -X'Old,
     X >= 0 => X =  X'Old);
```

### 3. Avoid proof-hostile constructs

Avoid unless explicitly required:

- Access types and allocators.
- Aliasing of mutable objects.
- Function side effects.
- Recursion.
- Exception-driven control flow.
- `goto`.
- Unbounded arithmetic in proof-critical paths.
- Variable exponentiation such as `2 ** D` when `D` varies.
- Implicitly modified global state.
- `pragma Assume` as a shortcut.

Use `pragma Assume` only when modeling a trusted external fact, hardware property, or separately justified axiom. Never use it to silence an unproved VC caused by weak code or weak contracts.

---

## Standard SPARK File Pattern

Use either aspect or pragma form.

### Package spec

```ada
package Example
with
  SPARK_Mode => On
is
   subtype Small_Count is Natural range 0 .. 255;

   procedure Increment
     (X : in out Small_Count)
   with
     Pre  => X < Small_Count'Last,
     Post => X = X'Old + 1;
end Example;
```

### Package body

```ada
package body Example
with
  SPARK_Mode => On
is
   procedure Increment
     (X : in out Small_Count)
   is
   begin
      X := X + 1;
   end Increment;
end Example;
```

---

## Agentic Verification Workflow

### Phase 0: Clarify the verification target

Ask or infer:

- Is the goal syntax-valid Ada, AoRTE, or functional correctness?
- Required assurance level:
  - Stone: SPARK subset syntax.
  - Bronze: flow analysis.
  - Silver: absence of run-time errors.
  - Gold: functional correctness against contracts.
  - Platinum: domain-specific safety/security properties.
- Are arrays fixed-size, unconstrained, 0-based, or 1-based?
- Are arithmetic bounds known?
- Are external C/hardware interfaces involved?
- Are there performance or memory restrictions?

### Phase 1: Generate proof-friendly design

Before implementation, create:

- Tight subtypes.
- Bounded integer ranges.
- Fixed lookup tables for small powers, constants, twiddle factors, etc.
- Explicit array index types.
- Helper postconditions.
- Global/Depends aspects when hidden state exists.
- Loop invariants and loop variants for non-trivial loops.

Prefer:

```ada
subtype Coefficient is Natural range 0 .. 3328;
subtype Degree is Natural range 0 .. 12;

Pow2 : constant array (Degree) of Positive :=
  (0 => 1,
   1 => 2,
   2 => 4,
   3 => 8,
   4 => 16,
   5 => 32,
   6 => 64,
   7 => 128,
   8 => 256,
   9 => 512,
   10 => 1024,
   11 => 2048,
   12 => 4096);
```

over repeated expressions such as:

```ada
2 ** D
```

when `D` is variable and proof-heavy.

### Phase 2: Compile first

Use GNAT compilation to catch syntax and semantic errors before proof.

Recommended checks:

```bash
gprbuild -P project.gpr
```

For runtime assertion testing:

```bash
gprbuild -P project.gpr -cargs -gnata -gnato -gnat-p
```

Meaning:

- `-gnata`: enable assertion/contract checking.
- `-gnato`: enable arithmetic overflow checks.
- `-gnat-p`: re-enable checks if suppressed elsewhere.

### Phase 3: Flow analysis

Run flow before proof.

```bash
gnatprove -P project.gpr --mode=flow
```

or:

```bash
gnatprove -P project.gpr --level=0
```

Fix all flow issues before attempting deep proof.

Common flow fixes:

- Assign all `out` parameters on every path.
- Add or correct `Global`.
- Add or correct `Depends`.
- Remove illegal aliasing.
- Initialize variables before use.
- Refactor side-effecting functions into procedures.

### Phase 4: Prove AoRTE

Run basic proof:

```bash
gnatprove -P project.gpr --level=1
```

If this fails, first suspect:

- Integer overflow.
- Array index out of bounds.
- Division by zero.
- Range check failure.
- Invalid subtype conversion.
- Missing precondition.
- Too-broad subtype.

Fix by:

- Tightening types.
- Adding preconditions.
- Adding intermediate assertions.
- Rewriting arithmetic to avoid intermediate overflow.
- Using lookup tables.
- Splitting complex expressions.

For faster feedback, prove packages individually:

```bash
gnatprove -P project.gpr --level=1 -u package_name.adb
```

### Phase 5: Prove functional contracts

Run stronger proof:

```bash
gnatprove -P project.gpr --level=2
```

For harder obligations:

```bash
gnatprove -P project.gpr --level=3 --timeout=15 --steps=100000
```

For solver diversity:

```bash
gnatprove -P project.gpr --level=3 --prover=cvc5,z3,altergo
```

For maximum proof effort (note: `--level=4` takes a lot of time, use only when necessary):

```bash
gnatprove -P project.gpr --level=4
```

For faster iteration, prove packages separately:

```bash
gnatprove -P project.gpr --level=2 -u package_name.adb
```

Use `--report=all` when you need complete visibility:

```bash
gnatprove -P project.gpr --level=2 --report=all
```

---

## Diagnostic Playbook

When GNATprove reports an unproved check, classify it before editing.

### 1. Real bug

Symptoms:

- Counterexample shows invalid input or boundary value.
- Runtime test with assertions fails.
- Arithmetic or index expression is genuinely unsafe.

Fix code or strengthen preconditions.

### 2. Missing contract

Symptoms:

- Callee computes a fact but does not state it in `Post`.
- Caller cannot prove a precondition after calling a helper.
- GNATprove suggests a missing postcondition.

Fix by adding postconditions to the helper.

Example:

```ada
procedure Decode
  (Input : in Encoded_Block;
   C     : out Coefficient)
with
  Post => C < Pow2 (Some_Degree);
```

Do not expect the caller to rediscover facts hidden inside the callee body.

### 3. Weak loop invariant

Symptoms:

- `loop invariant initialization might fail`
- `loop invariant preservation might fail`
- Postcondition fails after loop.
- Array index checks fail inside loop.

Use the four invariant obligations:

- INIT: invariant holds before first iteration.
- INSIDE: invariant proves checks inside loop.
- PRESERVE: invariant is maintained by each iteration.
- AFTER: invariant plus loop exit condition proves the final property.

### 4. Missing frame condition

When modifying arrays, explicitly state what remains unchanged.

Example:

```ada
for J in A'Range loop
   A (J) := F (A (J));

   pragma Loop_Invariant
     (for all K in A'First .. J =>
        A (K) = F (A'Loop_Entry (K)));

   pragma Loop_Invariant
     (for all K in J + 1 .. A'Last =>
        A (K) = A'Loop_Entry (K));
end loop;
```

Without the second invariant, GNATprove may assume later elements changed.

### 5. Prover limitation

Symptoms:

- Code and contracts are correct.
- Runtime checks pass.
- Simpler equivalent assertions prove.
- Failure involves multiplication, division, modulo, exponentiation, or quantified properties.

Fix by:

- Splitting expressions.
- Adding intermediate assertions.
- Using ghost variables.
- Calling SPARK lemma libraries.
- Rewriting nonlinear arithmetic.
- Using tables for small finite domains.
- Increasing solver resources only after simplifying the proof.

---

## Hard-Won Project Findings

Apply these recommendations aggressively.

### Bounded types beat broad invariants

Prefer:

```ada
subtype Byte_Index is Natural range 0 .. 255;
subtype Coeff is Natural range 0 .. 3328;
```

over:

```ada
Index : Natural;
Coeff : Natural;
```

A tight subtype often eliminates many range and overflow checks without extra assertions.

### Replace variable exponentiation with tables

Avoid proof-heavy expressions:

```ada
Limit := 2 ** D;
```

Prefer:

```ada
Limit := Pow2 (D);
```

where `Pow2` is a small constant table with a constrained index subtype.

### Array slice proofs need shape contracts

For unconstrained arrays, length alone is often insufficient.

Weak:

```ada
Pre => A'Length = N
```

Stronger:

```ada
Pre => A'First = 1 and A'Last = N
```

Best, when possible:

- Define APIs around a standard index base.
- Use fixed or constrained array subtypes.
- Avoid accepting arbitrary slices unless necessary.

### Every helper needs useful postconditions

If a helper establishes a bound, sortedness property, decoded coefficient range, initialized prefix, or normalization property, state it in `Post`.

Otherwise callers will fail to prove their own preconditions.

### Prefer formulas over mutable counters

Hidden loop counters create extra proof obligations.

If an index can be computed from the loop variable, prefer the formula.

Example preference:

```ada
Zeta_Index := Base + J;
```

over maintaining:

```ada
Zeta_Index := Zeta_Index + 1;
```

unless the counter is central to the algorithm and has strong invariants.

### Do not silence failures with `pragma Assume`

Bad:

```ada
pragma Assume (X < Bound);
```

Better:

```ada
pragma Assert (X < Bound);
```

or:

- add a precondition,
- tighten a subtype,
- add a helper postcondition,
- restructure the arithmetic,
- add a checked lemma.

### Type invariants are assumed only at the public boundary

A `Type_Invariant` (and a private type's representation properties) is assumed for
parameters of *public* subprograms and re-checked on their exit, but is **not**
assumed for body-internal or ghost subprograms. So an internal lemma/query that
relies on a representation invariant (e.g. "the backing store is consistent")
fails its well-definedness checks. Fix: factor the needed facts into a ghost
predicate and **thread it explicitly as a precondition** of every internal
subprogram; public operations discharge it from the type invariant. This single
move often clears a large class of "cannot prove ..." checks inside helpers.

### Keep ghost/model functions total

A ghost model gated by a strong precondition (e.g. the full data-structure
invariant) cannot be evaluated on **intermediate states** where that invariant is
temporarily broken (mid-rearrangement). Prefer a **total** model: weaken its
precondition to the minimum needed for well-definedness, making the body total by
construction (e.g. guard an insert with `if not Has_Key then Add else keep`). A
total model can be carried as a step-by-step loop invariant through an operation
that transiently violates the high-level invariant.

### Quantify invariants over the concrete index domain, not an abstract universe

Given a choice, state a structural invariant by quantifying over the **finite
concrete domain you iterate** (array indices/slots) rather than an abstract
universe (all possible keys/values). The forms are often equivalent for valid
states, but the index-quantified one needs no "set of all keys" axiomatization and
is **directly usable as a loop invariant** over the loop variable. Such a
refactor can be behavior-preserving (existing proofs still discharge) yet unlock
the hard ones.

Stronger still: once the property is index-quantified, you can often **delete the
abstract-universe axiom outright** — an imported `All_Keys`-style set plus its
`Automatic_Instantiation` membership lemma. Re-express every *lemma* that
re-establishes the property as a walk over the **concrete index range**,
instantiating any per-element helper at **each occupied slot's own element**
(`Other_Key := key@slot`) instead of iterating the abstract set. The convenience the
set provided — auto-instantiating its universal at any element term the solver
sees — must be replaced by explicit **pointwise facts**: occupancy agreement and
**`Logical_Equal` element agreement** between the two states (the latter also yields
congruence of derived functions like `Hash`, so equal keys share a probe run).
Removing the `Import` shrinks the trusted base — one fewer residual axiom.

### Bundle loop invariants only as far as per-pragma staging allows

Folding a loop's many `pragma Loop_Invariant`s into one `Inline_For_Proof` ghost
predicate is tempting for readability, but it can *break* the proof. GNATprove
discharges each `Loop_Invariant` as its **own** VC and lets a later invariant's
**preservation** rely on earlier invariants already re-established *in the current
iteration*; a single bundled conjunction loses that staging. A monolithic predicate
also tends to **overrun the solver** when it gathers several nested quantifiers into
one VC, and **existential (`for some`) facts instantiate especially poorly** inside a
large conjunction — they can fail even *initialization* that proved standalone.
Practical rule: fold only **self-contained, quantifier-light groups** behind named
predicates (this still documents intent and cuts clutter); keep existentials, and any
fact whose preservation depends on a sibling, as their **own** invariants. When a
bundled invariant fails, split it and re-prove to find which conjunct needed the cut
point. (Note: several base facts may *look* like restatements of the type invariant
but cannot be dropped — inside the operation the type invariant is suspended and is
often transiently violated, so they must be threaded explicitly.)

### Verify library operation contracts before designing around them

Read a library operation's actual pre/postcondition before building a proof on it.
Example: SPARK functional `Maps` has `Add` (insert a fresh key; Pre: key absent)
and `Set` (update an existing key; Post: `Same_Keys`) — there is **no total
upsert**. Watch for assertion-level guards (`SPARKlib_Full`, `SPARKlib_Defensive`)
that gate a contract on/off. Verify the API *before* a breaking change, not after.

Watch also for a library op that specifies its effect **only through its abstract
model**, e.g. `Free`/`Remove` whose `Post` says `Model(C).Used = Maps.Remove
(Model(C'Old).Used, k)` but says nothing directly about stored values. The
value-level fact a caller needs (e.g. `Get(C,i) = Get(C'Old,i)` for `i /= k`) then
has to chain `Get = Maps.Get(Model.Used, .)` through the container's
`Elements_Equal`-style lemma — solver-heavy, and the first thing to go flaky in a
small instance. **Anchor the model identity explicitly** at the call site
(`pragma Assert (Model(C).Used = Maps.Remove (Model(C'Old).Used, k));`) so the
underlying-value facts discharge deterministically.

### Default-initialized private values: carry properties via a function

To prove a `Type_Invariant` or `Default_Initial_Condition` for the **default
value** of a private type whose components include another private type, a
deferred-constant default gives the check no way to learn the constant's
properties. Idiom (as used by SPARK's own `Functional` containers' `Empty_*`):
make the empty/initial value a **function with a postcondition** carrying the
property, and use that function as the component's default expression — the
default-init check then gets the property from the `Post`.

### Refactor the specification before grinding proofs

When a proof feels disproportionately hard relative to the algorithm, suspect the
**specification's shape** first. Behavior-preserving refactors (index-quantified
invariants, total models, carrying facts in postconditions) frequently remove the
structural reason a proof is hard, at zero cost to existing VCs, and are far
cheaper than brute-forcing the original formulation with solver resources.

### Compose verified operations instead of duplicating their proofs

When a combined operation is the join of primitives you have **already verified**
(e.g. an *upsert* = update-if-present-else-insert), implement it by **delegating** to
them rather than re-deriving their model/structural obligations inline. Reusing the
primitives' postconditions collapses pages of duplicated ghost plumbing to a few
lines and centralizes any stabilization in one place. Branch on a **side-effect-free
query** so each delegated call sees the caller's *entry* state and its precondition
follows directly from the caller's: e.g. `if Present(K) then Update else Insert`,
where `Insert`'s `Size < Cap` requirement is exactly the surviving disjunct of the
caller's `Size < Cap or else Present(K)` precondition (the guard's negation). Cost is
usually one extra lookup — fine off the hot path, and worth the de-duplication.

### Single-element edits prove easily; rearrangements need more

A change touching **one** array element relates old/new models by a simple
inductive walk. An operation that **relocates many** elements (shift, compaction,
a sort step) does not — relate the models by **extensional equality** (same
keys/values), or maintain the model invariant **incrementally, one elementary move
at a time** (each move is again a single-element edit). For functional containers,
prove the small algebraic identities you need once via the extensional `"="`
(e.g. `Remove(Add(M,k,v),k)=M`; `Add(Remove(M,k),k',v')=Remove(Add(M,k',v'),k)`
for `k/=k'`), then reuse them.

### Proof-engineering tactics that pay off

- Functional-container models often expose a **witness postcondition** ("every
  element of the result comes from some position") — use it for the
  abstract-to-concrete direction.
- A check that proves on some runs and not others is **resource-borderline, not
  unsound** — its outcome flips with total-VC-workload changes elsewhere. Stabilize
  it deterministically by handing the solver the missing step in a focused
  `pragma Assert`: an **unfolded expression-function definition**, a **uniqueness
  witness** (e.g. "every slot mapping `K` holds the same ref" ⇒ `result = lookup`),
  or an explicit **functional-container identity** (`Model = Remove(Model'Old, k)`).
  Prefer this to bumping `--steps`/`--timeout`.
- A defaulted call and an explicitly-defaulted call are **different proof terms**:
  `f(x)` does not auto-unify with `f(x, Default)`. A lemma whose `Post` mentions
  `Model(M)` will not discharge a goal about `Model(M, First)` even when `First` *is*
  the default value — keep the exact term the caller uses, or add a bridging
  equality. (A classic trap when merging or redirecting lemmas.)
- Inside the package body, **ghost locals of a private type may freely violate its
  `Type_Invariant`** (checked only at the public boundary) — use this to build
  intermediate ghost states in a proof.
- Prototype pure sub-facts (algebraic identities, small combinatorial lemmas) in a
  **throwaway standalone file** with its own minimal `.gpr`; with no project
  dependencies these prove in seconds, then port the pattern back.
- Commit clean checkpoints so a regression is a trivial revert. It is fine to
  **transiently increase the open-VC count** while assembling a strong invariant
  or a multi-lemma proof — only the final state must be clean.

### A fact that proves as an assert may still not *instantiate* in a large context

Confining a *producer* to a small lemma is familiar; the dual is subtler. A
universal you can prove as a standalone `pragma Assert` exactly where it is needed
may still fail to *instantiate* at the specific term a later goal requires, once the
surrounding body is large (many hypotheses, a big trigger set). Move the **consumer**
into its own small ghost lemma whose `Pre` is that universal (plus the local shape
facts) and whose `Post` is the instantiated conclusion — the instantiation then runs
in a near-empty context and discharges. Confine *both* ends of a hard quantified
fact, not just the producer.

### Model as an opaque function for a stable cross-frame trigger; give it a *linear* precondition

When a value characterised by a nested arithmetic expression must survive a frame (a
single array update, a loop step), wrap the characterisation in a **non-inlined ghost
function** `M (args)`. Its *application* is one clean trigger term that re-matches
after instantiation; the *unfolded* nested `/`, `mod`, table expression does not.
Give the model a **linear** precondition (`P < K*D`, never `P/D <= K-1`) so callers
discharge a linear inequality while the nonlinear division check lands in the model's
own tiny VC. Order `and then` clauses so a bound precedes the product it guards
(`D in 1 .. 12` before `K*D`, or `K*D` overflows the contract checker).

### Frame congruence: `f(A)=f(B)` from `A=B` is free; Leibniz *into* an expression is not

Two "framing" shapes behave very differently. Propagating an **opaque function** over
**equal aggregates** — `f(A)=f(B)` given `A=B` (e.g. a model of two byte-equal
slices) — is ordinary congruence and discharges freely, often first try, even in a
big unit. **Substituting element equalities *into* an expression** — `A(i)=B(i)`
⟹ `(g(A(i)) …) = (g(B(i)) …)` under a `for all i, k` — does **not** discharge in a
large context. Design so cross-frame facts ride opaque-function equalities; when you
must frame an unfolded expression, confine the per-element scalar substitution to a
focused congruence lemma (nested loops, one element at a time).

### Snapshot *before* the loop, not inside its body

SPARK rejects a **non-scalar object declared inside a loop body before a loop
invariant** ("not yet supported"). To frame a per-iteration single-element update
against the pre-update array, declare the snapshot **before** the loop and assign it
at the top of the body; it splits the frame into array-equality (`New(i)=Snap(i)`,
standard) plus whatever congruence you need. Drop the snapshot's pre-loop
initialisation if the loop overwrites it wholesale, or expect an "unused assignment"
warning.

### `Relaxed_Initialization` when an invariant reads a partially-built `out` array

A loop that fills an `out` array and whose invariant/postcondition must mention the
**already-written prefix** trips "might not be initialized". Rather than a throwaway
`(others => …)` pre-init (which then warns "unused assignment"), mark the parameter
`Relaxed_Initialization => Output` and carry `Output (J)'Initialized` in **both** the
loop invariant and the postcondition; the post's full-range `'Initialized` gives
callers the usual all-initialised guarantee.

### A ghost procedure may *call* non-ghost procedures when its outputs are ghost

To state a round-trip as an explicit theorem — `Decode (Encode (x)) = x`, not merely
an abstract "if `Encode`'s post holds then …" lemma — write a **ghost** procedure
that actually **calls** the two non-ghost procedures into **ghost** locals/out-params
and proves the equality. SPARK permits ghost→non-ghost calls when every output is
ghost. Watch index origin: with `type T is array (Positive range <>)`, a `0`-based
local bound is a range-check failure — use `1 .. N`.

### Bridge a wide-integer body to a bounded model with an explicit no-overflow equality

When a body computes in `Long_Long_Integer` for headroom but the reviewable model is
`Natural`/bounded, GNATprove will not automatically equate the two arithmetics.
Assert the bridge once — `LLI (x)*LLI (y)+LLI (c) = LLI (x*y+c)`, having shown the
operands fit — then restate the result in the model type. The postcondition stays in
the small, standard-checkable domain while the body keeps its overflow headroom.

### Last resort: one trusted lemma, validated by exhaustive + random testing

If exactly one VC is genuinely GNATprove-hostile **and** it is a pure, decidable
identity over a small domain (a byte/bit indexing identity, a table fact), you can
extract it into a focused lemma with a `null` body — becoming the single unproved
check — and validate it **exhaustively plus randomly** in a unit test against an
independent reference implementation of the same identity. This deviates from a
0-unproved policy, so it needs explicit sign-off and a visible marker in the source;
everything downstream then trusts the lemma and proves clean. Prefer real proof — use
this only when the cost is clearly disproportionate and the identity is testable to
near-certainty.

---

## Loop Invariant Template

For loops over arrays, consider this structure:

```ada
for J in A'Range loop
   -- Body modifies A (J)

   pragma Loop_Invariant
     (J in A'Range);

   -- Processed prefix property
   pragma Loop_Invariant
     (for all K in A'First .. J =>
        Processed_Property (A (K)));

   -- Unmodified suffix frame condition
   pragma Loop_Invariant
     (for all K in J + 1 .. A'Last =>
        A (K) = A'Loop_Entry (K));
end loop;
```

For while loops, add a variant:

```ada
while Condition loop
   pragma Loop_Invariant (...);
   pragma Loop_Variant (Decreases => Remaining);
   ...
end loop;
```

Lexicographic variants are allowed:

```ada
pragma Loop_Variant
  (Decreases => Hours,
   Decreases => Minutes,
   Decreases => Seconds);
```

---

## Arithmetic Guidance

### Avoid intermediate overflow

Do not write preconditions that themselves may overflow.

Weak:

```ada
Pre => Left + Right <= T'Last
```

Better:

```ada
Pre => T'Last - Left >= Right
```

For subtraction:

```ada
Pre => Left >= Right
```

### Modular arithmetic

Modular types wrap by definition. If wraparound is not intended, guard operations explicitly.

```ada
function Add_No_Wrap (Left, Right : Word) return Word
with
  Pre => Word'Last - Left >= Right,
  Post => Add_No_Wrap'Result = Left + Right;
```

### Nonlinear arithmetic

SMT solvers often struggle with:

- multiplication of variables,
- division,
- modulo,
- exponentiation,
- quantified arithmetic.

Use:

- bounded subtypes,
- lookup tables,
- ghost variables,
- intermediate assertions,
- SPARK lemma libraries.

### Model recurrences with an unbounded-integer ghost + a monotonicity lemma

To prove functional correctness (Gold) of a routine computing a fast-growing
recurrence (Fibonacci, factorial, running sums), specifying the oracle as a
*machine-integer* ghost forces overflow obligations onto the model itself
(circular: you cannot bound `f(n)` without first knowing `f(n)`). Instead:

1. **Write the math model over `Big_Integer`** (`Ada.Numerics.Big_Numbers.Big_Integers`).
   Unbounded integers carry **no overflow VCs**, so the recursive ghost is a clean
   oracle. Give a recursive ghost expression function a `Subprogram_Variant` so
   GNATprove proves termination/well-definedness:

   ```ada
   function Math_Fib (N : Index) return Big_Integer is
     (if N < 2 then To_Big_Integer (N)
      else Math_Fib (N - 1) + Math_Fib (N - 2))
   with Ghost, Subprogram_Variant => (Decreases => N);

   function Fib (N : Index) return Natural
   with Post => To_Big_Integer (Fib'Result) = Math_Fib (N);
   ```

2. **Tie the machine loop to the model** with invariants
   (`To_Big_Integer (Curr) = Math_Fib (I)`, etc.).

3. **Discharge the machine-overflow check** of the accumulator addition with two small
   ghost lemmas proved by induction over a loop:
   - `Lemma_NonNeg`: `Math_Fib (K) >= 0` for all `K` (needed by monotonicity);
   - `Lemma_Monotonic (A, B)`: `A <= B => Math_Fib (A) <= Math_Fib (B)`.

   Calling `Lemma_Monotonic (I + 1, Max_Index)` before the addition bounds the next
   value by the largest in the (small, bounded) domain, which GNATprove evaluates as
   fitting in `Natural` — so the overflow VC discharges. **Keep the domain bounded**
   (`subtype Index is Natural range 0 .. Max_Index`) so the top value is concrete.

This reaches all-checks-proved at `--level=2` without `pragma Assume`.

---

## State Abstraction Pattern

Use `Abstract_State` to hide package internals while allowing contracts to mention state.

```ada
package Stack
with
  SPARK_Mode,
  Abstract_State => Stack_State,
  Initializes    => Stack_State
is
   subtype Element is Integer;

   function Is_Empty return Boolean
   with
     Global => Stack_State;

   procedure Push (X : Element)
   with
     Global => (In_Out => Stack_State),
     Pre    => not Is_Full;

   procedure Pop (X : out Element)
   with
     Global => (In_Out => Stack_State),
     Pre    => not Is_Empty;
end Stack;
```

In the body, refine the abstract state:

```ada
package body Stack
with
  SPARK_Mode,
  Refined_State => (Stack_State => (Top, Data))
is
   ...
end Stack;
```

If private variables are declared in the spec private part, use `Part_Of`.

---

## Coding Standard Rules

Follow these defaults unless the user explicitly requests otherwise.

| Rule | Requirement |
|---|---|
| RPP01 | Avoid `others` in `case` over enums when explicit coverage is practical. |
| RPP04 | Assign every `out` parameter on every path. |
| RPP06 | Functions should be side-effect free. Use procedures for state mutation. |
| RPP07 | Function parameters should be mode `in`. |
| RPP08 | Avoid mutable aliasing; encode non-aliasing assumptions in API design. |
| RPP12 | Avoid recursion. Prefer bounded iteration. |
| EXU01 | Do not raise exceptions as normal control flow; use preconditions. |

---

## Contract Design Patterns

### Exact shape for arrays

```ada
subtype Index is Positive range 1 .. 256;
type Block is array (Index) of Byte;
```

If unconstrained arrays are required:

```ada
type Byte_Array is array (Positive range <>) of Byte;

procedure Process (A : in out Byte_Array)
with
  Pre => A'First = 1 and A'Length = 256;
```

### Helper postcondition carrying bounds

```ada
procedure Normalize (X : in out Integer)
with
  Pre  => X in -1000 .. 1000,
  Post => X in 0 .. 255;
```

### Contract cases

```ada
procedure Clamp (X : in out Integer)
with
  Contract_Cases =>
    (X < 0   => X = 0,
     X > 255 => X = 255,
     others  => X = X'Old);
```

Use `others` in `Contract_Cases` when it improves completeness, but avoid `others` in enum `case` statements when explicit branch handling is safer.

---

## GNATprove Command Reference

### Basic

```bash
gnatprove -P project.gpr
```

Analyze one unit:

```bash
gnatprove -P project.gpr -u file.adb
```

### Modes

```bash
gnatprove -P project.gpr --mode=check
gnatprove -P project.gpr --mode=flow
gnatprove -P project.gpr --mode=prove
gnatprove -P project.gpr --mode=all
```

### Levels

```bash
gnatprove -P project.gpr --level=0   # flow/basic checks
gnatprove -P project.gpr --level=1   # basic proof, AoRTE focus
gnatprove -P project.gpr --level=2   # default/extended proof
gnatprove -P project.gpr --level=3   # deeper proof
gnatprove -P project.gpr --level=4   # maximum effort (note: takes a lot of time)
```

**Note:** `--level=4` requires significant time (often 1 hour or more). Use only when necessary.

### Useful switches

```bash
gnatprove -P project.gpr --report=all
gnatprove -P project.gpr --report=fail
gnatprove -P project.gpr --timeout=3600   # 1 hour for heavy proofs
gnatprove -P project.gpr --steps=100000
gnatprove -P project.gpr --prover=cvc5,z3,altergo
gnatprove -P project.gpr --info
```

### Recommended default invocation

For routine project verification, prefer this over `--report=all`:

```bash
gnatprove -P project.gpr --level=2 --report=fail --no-inlining --no-loop-unrolling -j0
```

- `--report=fail` — print only checks that did **not** prove; `--report=all` floods the
  output with `info: ... proved` lines for every discharged VC. Use `all` only when you
  specifically want to confirm *which* checks were attempted.
- `--no-inlining` — prove each subprogram against its **contract** only, not an inlined
  body. More deterministic and reproducible. (Note: `--report=all` *implies*
  `--no-inlining` already, so a passing `--report=all` run is also inlining-independent.)
- `--no-loop-unrolling` — prove loops via their **invariants**, not an unrolled body with
  static bounds. Forces you to write real invariants and keeps results stable.
- `-j0` — use all cores.

**Performance tips:**
- Evaluate Ada packages separately to improve feedback speed: `gnatprove -P project.gpr -u package_name.adb`
- Use lower levels first (`--level=0` or `--level=1`) for quick flow and AoRTE checks
- Only use `--level=4` when you need maximum proof effort and have time for long runs

**Caveat for generic units:** for heavily instantiated generics, partial analysis (`-u`, `--limit-subp`, `--limit-line`) can *disagree* with a full-project run — a check may appear proved in isolation but be unproved in an instantiation context (or vice versa), because each instance is re-analyzed in its own context. Use partial runs for fast iteration, but always **confirm final results with a full `gnatprove -P project.gpr` run** and trust the project summary over the partial one. (A `-u` on the *generic itself* proves nothing — "only instantiations are analyzed"; prove the instantiating project.)

Two corollaries for resource-borderline VCs:

- **Incremental runs reuse cached proved VCs and do not re-attempt them.** A flaky check can read *Success* on an incremental run while only a `gnatprove --clean` run actually re-proves it. Trust `--clean` for anything borderline (and for a definitive check count).
- **The same source VC can pass in one instantiation and fail in another** — smaller instances are often more fragile (a 4-element vs a 256-element table). After any change that shifts VC workload, re-verify **every** instantiating project `--clean`, not just one: a refactor in one subprogram can tip an unrelated borderline VC in another, even in code you did not touch.

Use `--info` to see useful prover details, including inlining decisions.

---

## Agent Behavior When Producing Code

When generating Ada/SPARK code:

1. Put `SPARK_Mode => On` in specs and bodies.
2. Use package specs as the primary contract boundary.
3. Prefer private types with visible query functions when invariants matter.
4. Define tight subtypes for all bounded domains.
5. Avoid arbitrary `Natural` arithmetic in proof-heavy code.
6. Avoid unconstrained arrays unless required.
7. If using unconstrained arrays, specify `First`, `Last`, and `Length`.
8. Add postconditions to helpers.
9. Add loop invariants before the user asks for them.
10. Add frame conditions for modified arrays.
11. Add `Loop_Variant` for while loops or non-obvious termination.
12. Prefer assertions over assumptions.
13. If proof fails, change the design before increasing prover resources.

---

## Agent Behavior When Debugging GNATprove Output

When given GNATprove output:

1. Identify the category:
   - flow,
   - initialization,
   - data dependency,
   - run-time check,
   - assertion,
   - functional contract,
   - termination.
2. Locate the failing source line and VC kind.
3. Determine whether the issue is:
   - real bug,
   - missing precondition,
   - missing postcondition,
   - weak loop invariant,
   - missing frame condition,
   - insufficient subtype bound,
   - nonlinear arithmetic limitation,
   - solver resource limitation.
4. Propose the smallest proof-friendly change.
5. Avoid `pragma Assume` unless explicitly justified.
6. If multiple fixes are possible, rank them:
   1. Tighten types.
   2. Add missing helper postconditions.
   3. Add exact preconditions.
   4. Add loop invariants/frame conditions.
   5. Refactor arithmetic or indexing.
   6. Add ghost code/lemmas.
   7. Tune prover resources.

---

## Candidate Contract and Invariant Ranking

When several candidate contracts or invariants are possible, prefer candidates that:

1. Are syntactically valid Ada/SPARK.
2. Mention the exact modified object.
3. Use bounded ranges and existing subtypes.
4. Avoid nonlinear arithmetic.
5. Avoid quantifiers unless array-wide properties require them.
6. State both processed and unprocessed regions of arrays.
7. Help the caller prove its next precondition.
8. Are inductive, not merely true at loop exit.
9. Do not expose private representation unnecessarily.
10. Avoid `pragma Assume`.

---

## C and Legacy Migration Guidance

For C interoperability, use Ada imports/exports carefully.

```ada
with System;

function C_Init return System.Address
with
  Import,
  Convention    => C,
  External_Name => "c_init";
```

Treat imported C functions as trusted boundaries:

- Wrap them in SPARK-facing packages.
- Isolate non-SPARK code.
- Model effects with `Global`.
- Validate returned values before using them.
- Add contracts to the Ada wrapper.
- Do not pretend imported code is proven unless separately verified.

---

## Output Style

When answering user requests:

- Provide compilable Ada/SPARK where possible.
- Include package spec and body if behavior is non-trivial.
- Include GNATprove commands to run.
- Explain the proof strategy briefly.
- If a proof may need invariants or lemmas, include them proactively.
- If making an assumption, label it clearly.
- Prefer precise contracts over prose-only explanations.

For debugging requests, provide:

1. Diagnosis.
2. Cause.
3. Minimal code change.
4. Why GNATprove will be able to prove it.
5. Command to rerun.

---

## Testing Contracts

Tests can validate contracts (if correctly compiled with `-gnata -gnato -gnat-p` switches). To be convincing, tests should:

- Exercise multiple calls to the same procedure/function with different inputs
- Interleave calls to demonstrate contract behavior across state changes
- Include boundary values and typical use cases
- At least 3 calls, interleaved with other operations

Example:

```ada
procedure Test_Abs_Value is
   X : Integer;
begin
   -- Call 1: negative value
   X := -10;
   Abs_Value (X);
   pragma Assert (X = 10);

   -- Call 2: zero
   X := 0;
   Abs_Value (X);
   pragma Assert (X = 0);

   -- Call 3: positive value
   X := 5;
   Abs_Value (X);
   pragma Assert (X = 5);

   -- Interleaved with other operations
   X := X + 3;
   Abs_Value (X);
   pragma Assert (X = 8);
end Test_Abs_Value;
```

---

## Quick Checklist

Before considering the task complete:

- [ ] `SPARK_Mode` enabled.
- [ ] Types are bounded where practical.
- [ ] Array index bases are explicit.
- [ ] Preconditions prevent invalid inputs and runtime errors.
- [ ] Postconditions expose facts needed by callers.
- [ ] `Global` and `Depends` are present when needed.
- [ ] All `out` parameters assigned on every path.
- [ ] Loops have invariants.
- [ ] Mutated arrays have frame conditions.
- [ ] While loops have variants.
- [ ] No unjustified `pragma Assume`.
- [ ] Flow analysis is clean.
- [ ] AoRTE proof attempted.
- [ ] Functional contracts attempted if required.


---


# Reference A: SPARK Language Subset Basics


SPARK is a formally defined subset of Ada designed for formal verification. The "Silver" level and above require following specific rules to allow `gnatprove` to reason about the code.

## Core Restrictions

- **No Access Types**: Pointers (access types) are generally forbidden in traditional SPARK (though "SPARK 2014" allows limited ownership models).
- **No Side Effects in Functions**: Functions must be "pure" (no global state modification) unless marked otherwise.
- **Controlled Aliasing**: Multiple names for the same memory location are restricted.
- **No Goto**: `goto` statements are prohibited.
- **Exception Handling**: SPARK code is usually designed to be "exception-free" (proven to not raise exceptions).

## Key Aspects and Pragmas

- `SPARK_Mode => On`: Activates SPARK analysis for a package or subprogram.
- `Pre => ...`: Preconditions (what must be true before calling).
- `Post => ...`: Postconditions (what is guaranteed after calling).
- `Contract_Cases => ...`: Specifies behavior for different input ranges.
- `Depends => ...`: Flow dependency (which inputs affect which outputs).
- `Global => ...`: Specifies which global variables are accessed.

## Example

```ada
package Math_Utils is
   pragma SPARK_Mode (On);

   procedure Swap (X, Y : in out Integer)
     with
       Post => X = Y'Old and Y = X'Old;

end Math_Utils;
```


---


# Reference B: Summary of SPARK Concepts (learn.adacore.com)


Key takeaways for writing high-assurance SPARK code.

## 1. The 5 Levels of Assurance

- **Stone**: Ada code with SPARK_Mode, but only using the SPARK subset syntax.
- **Bronze**: Flow analysis (no uninitialized variables, correct data flow).
- **Silver**: Absence of Run-Time Errors (AoRTE) - proven no overflows, index-out-of-bounds, etc.
- **Gold**: Functional correctness - code matches its formal specification (contracts).
- **Platinum**: Full formal verification including specialized properties (security, safety).

## 2. Flow Analysis

Checks that:
- Variables are initialized before use.
- Information flow matches the `Depends` and `Global` contracts.
- No hidden state is being modified.

## 3. Loop Invariants

Crucial for "Silver" and above. A `Loop_Invariant` must hold:
1. Before the loop starts.
2. After each iteration of the loop.
It "carries" the information the prover needs to reason about the loop's effect.

## 4. Ghost Code

Code marked with `with Ghost` or `pragma Ghost`.
- Used only for verification (contracts, lemmas).
- Removed by the compiler in the final binary.
- Allows defining complex properties without affecting production performance.

## 5. Formal Container Library

Standard Ada containers are hard to prove. Use the `Ada.Containers.Functional_Vectors` or `Ada.Containers.Formal_Indefinite_Vectors` which are designed for SPARK analysis.

## 6. Type Invariants

Define properties that must always hold for a type (e.g., "The balance must never be negative").
```ada
type Account is private
  with Type_Invariant => Balance (Account) >= 0;
```


---


# Reference C: gnatprove Command Reference


`gnatprove` is the formal verification tool for SPARK. It performs flow analysis and proof of properties.

## Basic Usage

- `gnatprove -P project.gpr`: Run analysis on the entire project.
- `gnatprove -P project.gpr -u file.adb`: Analyze a specific file.

## Proof Levels (--level)

- **Level 0**: Flow analysis only (checks initialized variables, global dependencies).
- **Level 1**: Basic proof (absence of run-time errors like overflow, division by zero).
- **Level 2** (Default): Extended proof (verifies simple contracts).
- **Level 3**: Deep proof (verifies complex contracts, loop invariants).
- **Level 4**: Exhaustive proof (highest effort, longest time).

## Common Switches

- `--report=all`: Report all results (including successes).
- `--report=fail`: Report only failures (default).
- `--steps=N`: Max number of prover steps per property.
- `--timeout=N`: Max time in seconds per property.
- `--mode=[check|flow|prove|all]`: Limit the analysis phase.
  - `check`: Syntax and semantic checks.
  - `flow`: Data flow analysis.
  - `prove`: Formal proof of properties.

## Analyzing Results

`gnatprove` generates a report file and adds messages to the compiler output.
- **Proved**: The property is guaranteed to hold.
- **Unproved**: The prover couldn't find a proof (might be a bug or missing invariant).
- **False**: The prover found a counter-example (definite bug).
