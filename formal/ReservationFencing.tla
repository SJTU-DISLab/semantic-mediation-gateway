-------------------------- MODULE ReservationFencing --------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Gateways, MaxFence, MaxAttempts

ASSUME /\ IsFiniteSet(Gateways)
       /\ Cardinality(Gateways) >= 2
       /\ MaxFence >= 3
       /\ MaxAttempts >= 2

NoOwner == "NO_OWNER"
States == {"NONE", "RESERVED", "UNCERTAIN", "SUCCEEDED", "FAILED"}
AdmissionStates == {"NONE", "ADMITTED", "FORWARDED", "RECEIPTED", "UNCERTAIN"}

VARIABLES
    policyPublished,
    policyActive,
    state,
    owner,
    fence,
    scopeFence,
    leaseExpired,
    validationValid,
    validationOwner,
    validationFence,
    admissionState,
    admissionCount,
    admittedOwner,
    admittedFence,
    forwarded,
    permittedAtAdmission,
    receiptValid,
    receiptFence,
    terminalHashPresent,
    attempts,
    staleAdmissionAccepted

vars == <<
    policyPublished, policyActive, state, owner, fence, scopeFence,
    leaseExpired, validationValid, validationOwner, validationFence,
    admissionState, admissionCount, admittedOwner, admittedFence,
    forwarded, permittedAtAdmission, receiptValid, receiptFence,
    terminalHashPresent, attempts, staleAdmissionAccepted
>>

TypeOK ==
    /\ policyPublished \in BOOLEAN
    /\ policyActive \in BOOLEAN
    /\ state \in States
    /\ owner \in Gateways \union {NoOwner}
    /\ fence \in 0..MaxFence
    /\ scopeFence \in 0..MaxFence
    /\ leaseExpired \in BOOLEAN
    /\ validationValid \in BOOLEAN
    /\ validationOwner \in Gateways \union {NoOwner}
    /\ validationFence \in 0..MaxFence
    /\ admissionState \in AdmissionStates
    /\ admissionCount \in 0..1
    /\ admittedOwner \in Gateways \union {NoOwner}
    /\ admittedFence \in 0..MaxFence
    /\ forwarded \in BOOLEAN
    /\ permittedAtAdmission \in BOOLEAN
    /\ receiptValid \in BOOLEAN
    /\ receiptFence \in 0..MaxFence
    /\ terminalHashPresent \in BOOLEAN
    /\ attempts \in 0..MaxAttempts
    /\ staleAdmissionAccepted \in BOOLEAN

Init ==
    /\ policyPublished = FALSE
    /\ policyActive = FALSE
    /\ state = "NONE"
    /\ owner = NoOwner
    /\ fence = 0
    /\ scopeFence = 0
    /\ leaseExpired = FALSE
    /\ validationValid = FALSE
    /\ validationOwner = NoOwner
    /\ validationFence = 0
    /\ admissionState = "NONE"
    /\ admissionCount = 0
    /\ admittedOwner = NoOwner
    /\ admittedFence = 0
    /\ forwarded = FALSE
    /\ permittedAtAdmission = FALSE
    /\ receiptValid = FALSE
    /\ receiptFence = 0
    /\ terminalHashPresent = FALSE
    /\ attempts = 0
    /\ staleAdmissionAccepted = FALSE

PublishPolicy ==
    /\ ~policyPublished
    /\ policyPublished' = TRUE
    /\ policyActive' = TRUE
    /\ UNCHANGED <<state, owner, fence, scopeFence, leaseExpired,
                    validationValid, validationOwner, validationFence,
                    admissionState, admissionCount, admittedOwner, admittedFence,
                    forwarded, permittedAtAdmission, receiptValid, receiptFence,
                    terminalHashPresent, attempts, staleAdmissionAccepted>>

Reserve(gateway) ==
    /\ state = "NONE"
    /\ policyPublished
    /\ policyActive
    /\ scopeFence < MaxFence
    /\ state' = "RESERVED"
    /\ owner' = gateway
    /\ scopeFence' = scopeFence + 1
    /\ fence' = scopeFence + 1
    /\ leaseExpired' = FALSE
    /\ UNCHANGED <<policyPublished, policyActive,
                    validationValid, validationOwner, validationFence,
                    admissionState, admissionCount, admittedOwner, admittedFence,
                    forwarded, permittedAtAdmission, receiptValid, receiptFence,
                    terminalHashPresent, attempts, staleAdmissionAccepted>>

ExpireLease ==
    /\ state = "RESERVED"
    /\ ~leaseExpired
    /\ leaseExpired' = TRUE
    /\ UNCHANGED <<policyPublished, policyActive, state, owner, fence, scopeFence,
                    validationValid, validationOwner, validationFence,
                    admissionState, admissionCount, admittedOwner, admittedFence,
                    forwarded, permittedAtAdmission, receiptValid, receiptFence,
                    terminalHashPresent, attempts, staleAdmissionAccepted>>

Takeover(gateway) ==
    /\ state = "RESERVED"
    /\ leaseExpired
    /\ gateway # owner
    /\ policyActive
    /\ scopeFence < MaxFence
    /\ owner' = gateway
    /\ scopeFence' = scopeFence + 1
    /\ fence' = scopeFence + 1
    /\ leaseExpired' = FALSE
    /\ UNCHANGED <<policyPublished, policyActive, state,
                    validationValid, validationOwner, validationFence,
                    admissionState, admissionCount, admittedOwner, admittedFence,
                    forwarded, permittedAtAdmission, receiptValid, receiptFence,
                    terminalHashPresent, attempts, staleAdmissionAccepted>>

ValidateFinality(gateway, token) ==
    /\ attempts < MaxAttempts
    /\ attempts' = attempts + 1
    /\ validationOwner' = gateway
    /\ validationFence' = token
    /\ validationValid' =
        /\ state = "RESERVED"
        /\ gateway = owner
        /\ token = fence
        /\ policyActive
    /\ UNCHANGED <<policyPublished, policyActive, state, owner, fence, scopeFence,
                    leaseExpired, admissionState, admissionCount, admittedOwner,
                    admittedFence, forwarded, permittedAtAdmission, receiptValid,
                    receiptFence, terminalHashPresent, staleAdmissionAccepted>>

AdmitValidated ==
    /\ validationValid
    /\ state = "RESERVED"
    /\ validationOwner = owner
    /\ validationFence = fence
    /\ admissionCount = 0
    /\ admissionCount' = 1
    /\ admissionState' = "ADMITTED"
    /\ admittedOwner' = validationOwner
    /\ admittedFence' = validationFence
    /\ permittedAtAdmission' = TRUE
    /\ staleAdmissionAccepted' =
        staleAdmissionAccepted \/ validationOwner # owner \/ validationFence # fence
    /\ UNCHANGED <<policyPublished, policyActive, state, owner, fence, scopeFence,
                    leaseExpired, validationValid, validationOwner, validationFence,
                    forwarded, receiptValid, receiptFence, terminalHashPresent, attempts>>

ForwardAdmitted ==
    /\ admissionState = "ADMITTED"
    /\ admissionCount = 1
    /\ ~forwarded
    /\ forwarded' = TRUE
    /\ admissionState' = "FORWARDED"
    /\ UNCHANGED <<policyPublished, policyActive, state, owner, fence, scopeFence,
                    leaseExpired, validationValid, validationOwner, validationFence,
                    admissionCount, admittedOwner, admittedFence, permittedAtAdmission,
                    receiptValid, receiptFence, terminalHashPresent, attempts,
                    staleAdmissionAccepted>>

PersistReceipt ==
    /\ admissionState = "FORWARDED"
    /\ forwarded
    /\ ~receiptValid
    /\ receiptValid' = TRUE
    /\ receiptFence' = admittedFence
    /\ admissionState' = "RECEIPTED"
    /\ UNCHANGED <<policyPublished, policyActive, state, owner, fence, scopeFence,
                    leaseExpired, validationValid, validationOwner, validationFence,
                    admissionCount, admittedOwner, admittedFence, forwarded,
                    permittedAtAdmission, terminalHashPresent, attempts,
                    staleAdmissionAccepted>>

FinalizeSuccess(gateway, token) ==
    /\ state = "RESERVED"
    /\ ~leaseExpired
    /\ gateway = owner
    /\ token = fence
    /\ admissionState = "RECEIPTED"
    /\ receiptValid
    /\ receiptFence = token
    /\ admissionCount = 1
    /\ state' = "SUCCEEDED"
    /\ terminalHashPresent' = TRUE
    /\ UNCHANGED <<policyPublished, policyActive, owner, fence, scopeFence,
                    leaseExpired, validationValid, validationOwner, validationFence,
                    admissionState, admissionCount, admittedOwner, admittedFence,
                    forwarded, permittedAtAdmission, receiptValid, receiptFence,
                    attempts, staleAdmissionAccepted>>

FinalizeFailure(gateway, token) ==
    /\ state = "RESERVED"
    /\ ~leaseExpired
    /\ gateway = owner
    /\ token = fence
    /\ admissionCount = 0
    /\ state' = "FAILED"
    /\ terminalHashPresent' = TRUE
    /\ UNCHANGED <<policyPublished, policyActive, owner, fence, scopeFence,
                    leaseExpired, validationValid, validationOwner, validationFence,
                    admissionState, admissionCount, admittedOwner, admittedFence,
                    forwarded, permittedAtAdmission, receiptValid, receiptFence,
                    attempts, staleAdmissionAccepted>>

MarkUncertain(gateway, token) ==
    /\ state = "RESERVED"
    /\ gateway = owner
    /\ token = fence
    /\ state' = "UNCERTAIN"
    /\ admissionState' = "UNCERTAIN"
    /\ terminalHashPresent' = TRUE
    /\ UNCHANGED <<policyPublished, policyActive, owner, fence, scopeFence,
                    leaseExpired, validationValid, validationOwner, validationFence,
                    admissionCount, admittedOwner, admittedFence, forwarded,
                    permittedAtAdmission, receiptValid, receiptFence, attempts,
                    staleAdmissionAccepted>>

Next ==
    \/ PublishPolicy
    \/ ExpireLease
    \/ \E gateway \in Gateways : Reserve(gateway)
    \/ \E gateway \in Gateways : Takeover(gateway)
    \/ \E gateway \in Gateways, token \in 0..MaxFence : ValidateFinality(gateway, token)
    \/ AdmitValidated
    \/ ForwardAdmitted
    \/ PersistReceipt
    \/ \E gateway \in Gateways, token \in 0..MaxFence : FinalizeSuccess(gateway, token)
    \/ \E gateway \in Gateways, token \in 0..MaxFence : FinalizeFailure(gateway, token)
    \/ \E gateway \in Gateways, token \in 0..MaxFence : MarkUncertain(gateway, token)

Spec == Init /\ [][Next]_vars

ReservationUniqueness ==
    state # "NONE" => /\ owner \in Gateways
                       /\ fence > 0
                       /\ fence <= scopeFence

StaleOwnerExclusion == ~staleAdmissionAccepted

AtMostOnceAdmission == admissionCount <= 1

DenyNeverForward == forwarded => permittedAtAdmission

ValidatedFenceAtAdmission ==
    admissionCount = 1 => /\ admittedOwner \in Gateways
                           /\ admittedFence > 0
                           /\ permittedAtAdmission

FinalizedSuccessImpliesReceipt ==
    state = "SUCCEEDED" => /\ receiptValid
                            /\ admissionState = "RECEIPTED"
                            /\ admissionCount = 1
                            /\ receiptFence = fence
                            /\ terminalHashPresent

TerminalStateHasEvidence ==
    state \in {"UNCERTAIN", "SUCCEEDED", "FAILED"} => terminalHashPresent

=============================================================================
