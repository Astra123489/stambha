//! ACM's commands over its pool of credential sets (contexts), after the
//! reference executor `_ProcessRawCommand` (26B123 VA 0xfffffe00092954b8).
//!
//! **Contexts.** `CreateCredentialSet` 0xfffffe0009296b3c takes exactly a
//! u32, the session UID, and makes a set with a random 16-byte handle
//! (`Util_GenerateRandom`, never the null handle `__nullHandle`, never the
//! all-0xff global set's, never one in use; retried), the tracking number
//! `counter % 99901 + 100` from a counter that starts at 0
//! (`__credSetTrackingNumberCounter`, +0x198..+0x1c8) and the
//! non-auto-disposable flag for command 52. Its output is the handle, the
//! logging level byte and the u32 tracking number; command 1 stops after
//! the level. At most 0xc0 sets are non-auto-disposable (-31, +0x2ac); when
//! all 0x100 places are used, the least recently used auto-disposable set is
//! deleted for the new one (+0x354..+0x440).
//!
//! **Credentials.** `DeserializeAddCredential` 0xfffffe00092d9f5c reads the
//! handle, a credential and a u32 scope. A credential is 32 bytes of header
//! (u32 type at 0, domain at 4 below 4, a u32 at 8 at most 0x100, the data
//! length at 0x1c) and its data, whose length is fixed per type
//! (`DeserializeCredential` 0xfffffe00092d9094): PassphraseEntered (2) has
//! 0x88 bytes, a u32 purpose, the u32 passphrase length and 128 bytes
//! (`ACMCredentialSetProperty` in LocalAuthenticationCore 0x1b24fb0d4
//! stores at most 0x80 bytes at data+8 with the length at data+4);
//! PasscodeValidated (1) has 0x1c. Scope bit 0 is the context, bit 1 the
//! global set (`addCredential` 0xfffffe0009290c80, "scope ==
//! kACMScopeContext" with scope 1).
//!
//! **Data.** ContextSetData (`Exec_ACMContextSetData` 0xfffffe0009289f48)
//! and ContextGetData (`Exec_ACMContextGetData` 0xfffffe0009289c30) keep
//! one item per data type in the context's storage (`Storage_SetData`
//! 0xfffffe00092e14fc, `Storage_GetDataProperty` 0xfffffe00092e010c), whose
//! fifteen types are the slots of `_storageSlots` 0xfffffe000cb40990 (0x70
//! bytes each: the type, the read and write caller masks at +8 and +0x10,
//! flags at +0x18, the largest item at +0x20). SetData's input
//! (`LibSer_StorageSetData_Deserialize` 0xfffffe00092dc2ac) is the handle,
//! the u32 type, the u32 data length, the data and parameters; less than 24
//! bytes, or a length past the input, is -3. A type past the slots is -3
//! (`findSlot` 0xfffffe00092e0a80), data past its slot's size -20
//! (`validateInputData` 0xfffffe00092e1c00), and no data clears the item.
//! GetData's (`LibSer_StorageGetData_Deserialize` 0xfffffe00092dc78c) is
//! the handle, a u32 whose low half is the type and high half the property
//! (0, the data itself), a size-only byte and parameters; 20 bytes or fewer
//! is -3. It answers the data, or with the size-only byte its u32 length;
//! an item never set is empty (inferred: `findItem` 0xfffffe00092e29e0
//! finds no item without an error). LocalAuthentication gets and sets one
//! such item each time its password sheet takes a password (Pajerito79's
//! 0.6.5 test 3: command 41 with 25 bytes, then 40 with 37, at each of five
//! tries, each refused, and no password was ever checked).
//!
//! **Environment.** Get- and SetEnvironmentVariable reach the variables of
//! [`environment`]; Lockdown Mode (41), which lives in the persistent
//! locker, reads as off.
//!
//! **Model.** Only PassphraseEntered is added from the AP: PasscodeValidated
//! comes from the keystore's verify ([`Link::passcode_validated`]), so no
//! client can claim a passcode it did not give. The global set, other
//! credential types, credential lifetimes beyond their context, usage
//! counts, ACL parameters, the storage's caller masks, data lifetimes and
//! other properties, and the two types a provider makes (13 and 14, flags
//! bit 3) are not modeled; each is named once when a request needs it.
use super::super::Entropy;
use super::super::observe::Journal;
use super::environment::{Refused, Variables};
use super::policy;
use crate::Result;
use alloc::{format, string::String, vec, vec::Vec};
use stela_contracts::refuse;
use zeroize::Zeroizing;

pub const HANDLE_BYTES: usize = 16;
/// An ACM context's handle, which is also its external form.
pub type Handle = [u8; HANDLE_BYTES];
const NULL_HANDLE: Handle = [0; HANDLE_BYTES];
const GLOBAL_HANDLE: Handle = [0xff; HANDLE_BYTES];

/// `handleExists` 0xfffffe0009293480 on a context never externalized.
const NOT_EXTERNALIZED: i32 = -1;
/// `findCredentialSet` 0xfffffe000928b188 for a handle in no set.
const NO_CONTEXT: i32 = -2;
/// kACMErrorBadParameter.
pub(super) const BAD_PARAMETER: i32 = -3;
/// The non-auto-disposable sets are all used.
const POOL_FULL: i32 = -31;

const CONTEXT_CREATE: u8 = 1;
const CONTEXT_DELETE: u8 = 2;
const VERIFY_POLICY: u8 = 3;
const CONTAINS_CREDENTIAL_TYPE: u8 = 4;
const ADD_CREDENTIAL: u8 = 5;
const REMOVE_CREDENTIAL_BY_TYPE: u8 = 9;
/// Also what `performSCRDInitialization` sends with no input: the level is
/// the command head's byte 5 (`_ProcessRawCommand`+0x678).
const SET_LOGGING_LEVEL: u8 = 10;
const HANDLE_EXISTS: u8 = 18;
const EXTERNALIZE_CONTEXT: u8 = 19;
const GET_SUPPORTED_VERSION: u8 = 22;
const SET_ENVIRONMENT_VARIABLE: u8 = 24;
const GET_ENVIRONMENT_VARIABLE: u8 = 25;
/// SetEnvironmentVariable with parameters: `ACMCmdRequest_
/// SetEnvironmentVariableExtended`, the u32 variable, the u32 version
/// [`EXTENDED_VERSION`], the u32 data length, 32 bytes of policy parameters
/// and the data at [`EXTENDED_DATA`].
const SET_ENVIRONMENT_VARIABLE_EXTENDED: u8 = 44;
const CONTEXT_CREATE_WITH_TRACKING: u8 = 36;
const HANDLE_EXISTS_WITH_TRACKING: u8 = 37;
const CONTEXT_CREATE_NON_AUTO_DISPOSABLE_WITH_TRACKING: u8 = 52;
const CONTEXT_SET_DATA: u8 = 40;
const CONTEXT_GET_DATA: u8 = 41;

/// Each storage data type's largest item (`_storageSlots` +0x20) and
/// whether a provider makes its data (flags bit 3, `handleDynamicSlot`).
const SLOTS: [(usize, bool); 15] = [
    (0, false),
    (0xe00, false),
    (0x20, false),
    (0xe00, false),
    (0x6f8, false),
    (0x100, false),
    (0xe00, false),
    (0x100, false),
    (0x2b, false),
    (0x14, false),
    (0x10, false),
    (0xe00, false),
    (0x100, false),
    (0x20, true),
    (0x20, true),
];
/// SetData's bytes before its data: the handle, the type and the length.
const SET_DATA_HEAD: usize = HANDLE_BYTES + 8;
/// GetData's bytes before its parameters: the handle, the type and
/// property, and the size-only byte.
const GET_DATA_HEAD: usize = HANDLE_BYTES + 5;
/// `validateInputData` for data past its slot's size.
const TOO_LARGE: i32 = -20;

/// `_getVersion` 0xfffffe0009299478's answer.
const SUPPORTED_VERSION: u8 = 2;
/// `gACMLoggingLevel`'s initial value in the kext (0xfffffe000cb40988),
/// taken as sepOS's until the kernel sets one.
const INITIAL_LOGGING_LEVEL: u8 = 0x28;
/// The environment variable `LDMCheckParity` compares with NVRAM.
const LOCKDOWN_MODE: u32 = 41;
const LOCKDOWN_OFF: u8 = 0;
/// The executor's answer to a command shorter than its input
/// (`Exec_ACMGetEnvironmentVariable`+0x194,
/// `Exec_ACMSetEnvironmentVariable` 0xfffffe0009289668 +0x1b8, +0x248).
const SHORT_COMMAND: i32 = -5;
/// `kCmdCurrentVersion_SetEnvironmentVariableExtended`.
const EXTENDED_VERSION: u32 = 2;
const EXTENDED_DATA: usize = 0x2c;
/// The executor's answer to another extended version (+0x240).
const BAD_VERSION: i32 = -15;

const SETS: usize = 0x100;
const NON_AUTO_DISPOSABLE_SETS: usize = 0xc0;
const TRACKING_MODULUS: u32 = 99_901;
const TRACKING_BASE: u32 = 100;
/// Tries for a fresh random handle; a bound of the model, not of ACM.
const HANDLE_TRIES: usize = 8;
/// Credentials one context holds; a bound of the model, not of ACM.
const CREDENTIALS_PER_SET: usize = 16;

pub(super) const PASSCODE_VALIDATED: u32 = 1;
const PASSPHRASE_ENTERED: u32 = 2;
const CREDENTIAL_HEADER: usize = 0x20;
const PASSPHRASE_DATA: usize = 0x88;
const PASSPHRASE_MAX: usize = 0x80;
const PASSCODE_VALIDATED_DATA: usize = 0x1c;
const SCOPE_CONTEXT: u32 = 1;
const ADD_INPUT_MIN: usize = 0x34;
const TYPE_AND_SCOPE_INPUT: usize = HANDLE_BYTES + 8;

/// A command's head after the magic.
#[derive(Clone, Copy)]
pub(super) struct Head {
    pub command: u8,
    /// Byte 5: the level of [`SET_LOGGING_LEVEL`].
    pub argument: u8,
    /// Byte 7: the version the requirement serializer follows.
    pub version: u8,
}

/// Why a command produced no output.
pub(super) enum Failure {
    /// The executor's own answer: its ACM error code.
    Acm(i32),
    /// Outside the model: refused and reported.
    Unmodeled(stela_contracts::Refusal),
}

impl From<i32> for Failure {
    fn from(code: i32) -> Self {
        Self::Acm(code)
    }
}

/// What the keystore asks of the credential manager inside the SEP.
pub trait Link {
    /// The passphrase of the newest PassphraseEntered credential in
    /// `context`.
    fn passphrase(&self, context: &Handle) -> Result<Zeroizing<Vec<u8>>>;
    fn exists(&self, context: &Handle) -> bool;
    /// Give `context` a PasscodeValidated credential.
    fn passcode_validated(&mut self, context: &Handle) -> Result<()>;
}

/// No credential manager: every ACM reference is refused.
pub struct Unlinked;

impl Link for Unlinked {
    fn passphrase(&self, _: &Handle) -> Result<Zeroizing<Vec<u8>>> {
        Err(refuse!(
            "SEP keybag verify names an ACM context, and no credential manager runs"
        ))
    }
    fn exists(&self, _: &Handle) -> bool {
        false
    }
    fn passcode_validated(&mut self, _: &Handle) -> Result<()> {
        Err(refuse!(
            "SEP keybag verify names an ACM context, and no credential manager runs"
        ))
    }
}

struct Credential {
    kind: u32,
    data: Zeroizing<Vec<u8>>,
}

struct Set {
    handle: Handle,
    tracking: u32,
    non_auto_disposable: bool,
    externalized: bool,
    /// Its place in the use order: larger is more recent.
    used: u64,
    credentials: Vec<Credential>,
    /// The storage's items: each data type with its data.
    data: Vec<(u32, Zeroizing<Vec<u8>>)>,
}

/// ACM's credential sets, as the SEP keeps them for this boot.
pub struct Credentials {
    sets: Vec<Set>,
    tracking: u32,
    uses: u64,
    logging: u8,
    variables: Variables,
    diagnostics: Journal,
    reported: Vec<String>,
}

impl Default for Credentials {
    fn default() -> Self {
        Self {
            sets: Vec::new(),
            tracking: 0,
            uses: 0,
            logging: INITIAL_LOGGING_LEVEL,
            variables: Variables::new(),
            diagnostics: Journal::default(),
            reported: Vec::new(),
        }
    }
}

impl Credentials {
    /// Name what is not modeled, once per boot each; never a secret.
    fn report(&mut self, line: String) {
        if !self.reported.contains(&line) {
            self.diagnostics
                .record(format!("SEP credential manager: {line}"));
            self.reported.push(line);
        }
    }

    fn unmodeled(&mut self, line: String, reason: stela_contracts::Refusal) -> Failure {
        self.report(line);
        Failure::Unmodeled(reason)
    }

    /// The diagnostics lines waiting for the boot log.
    pub(in super::super) fn diagnostics(&mut self) -> impl Iterator<Item = String> + '_ {
        self.diagnostics.drain()
    }

    /// The contexts in the pool.
    #[cfg(test)]
    pub fn contexts(&self) -> usize {
        self.sets.len()
    }

    /// Run one command on `input`, the bytes after its head.
    pub(super) fn execute(
        &mut self,
        head: Head,
        input: &[u8],
        entropy: &mut dyn Entropy,
    ) -> core::result::Result<Vec<u8>, Failure> {
        match head.command {
            GET_SUPPORTED_VERSION => {
                if input.len() != 1 {
                    return Err(BAD_PARAMETER.into());
                }
                Ok(vec![SUPPORTED_VERSION])
            }
            SET_LOGGING_LEVEL => {
                self.logging = head.argument;
                Ok(Vec::new())
            }
            CONTEXT_CREATE
            | CONTEXT_CREATE_WITH_TRACKING
            | CONTEXT_CREATE_NON_AUTO_DISPOSABLE_WITH_TRACKING => self.create(
                input,
                head.command == CONTEXT_CREATE_NON_AUTO_DISPOSABLE_WITH_TRACKING,
                head.command != CONTEXT_CREATE,
                entropy,
            ),
            CONTEXT_DELETE => {
                let handle = handle_input(input)?;
                usable(&handle)?;
                let at = self.position(&handle)?;
                self.sets.remove(at);
                Ok(Vec::new())
            }
            HANDLE_EXISTS | HANDLE_EXISTS_WITH_TRACKING => {
                let handle = handle_input(input)?;
                if handle == GLOBAL_HANDLE {
                    return Err(self.global("handle query"));
                }
                let set = self.find(&handle)?;
                if !set.externalized {
                    return Err(NOT_EXTERNALIZED.into());
                }
                let tracking = set.tracking;
                // handleExistsSerialized 0xfffffe0009298678: u32 1, then for
                // 37 the tracking number at byte 5. Byte 4 is not written
                // there; this model sends 0.
                let mut output = vec![0; 5];
                output[0] = 1;
                if head.command == HANDLE_EXISTS_WITH_TRACKING {
                    output.extend_from_slice(&tracking.to_le_bytes());
                }
                Ok(output)
            }
            EXTERNALIZE_CONTEXT => {
                let handle = handle_input(input)?;
                usable(&handle)?;
                self.find(&handle)?.externalized = true;
                Ok(Vec::new())
            }
            ADD_CREDENTIAL => self.add(input),
            CONTAINS_CREDENTIAL_TYPE | REMOVE_CREDENTIAL_BY_TYPE => {
                let (handle, kind, scope) = type_and_scope(input)?;
                if handle == NULL_HANDLE {
                    return Err(BAD_PARAMETER.into());
                }
                if scope != SCOPE_CONTEXT || handle == GLOBAL_HANDLE {
                    return Err(self.global("credential scope other than the context"));
                }
                let set = self.find(&handle)?;
                if head.command == REMOVE_CREDENTIAL_BY_TYPE {
                    set.credentials.retain(|credential| credential.kind != kind);
                    return Ok(Vec::new());
                }
                // containsCredentialType 0xfffffe0009292c08 fails a type
                // the set lacks with kACMErrorNotFound, -7, which
                // containsCredentialTypeSerialized 0xfffffe000929823c
                // answers as a u32 0.
                let found = set.credentials.iter().any(|c| c.kind == kind);
                Ok(u32::from(found).to_le_bytes().to_vec())
            }
            VERIFY_POLICY => self.verify_policy(head.version, input),
            CONTEXT_SET_DATA => self.set_data(input).map(|()| Vec::new()),
            CONTEXT_GET_DATA => self.get_data(input),
            GET_ENVIRONMENT_VARIABLE => self.environment_variable(input),
            SET_ENVIRONMENT_VARIABLE | SET_ENVIRONMENT_VARIABLE_EXTENDED => self
                .set_environment_variable(head.command == SET_ENVIRONMENT_VARIABLE_EXTENDED, input)
                .map(|()| Vec::new()),
            command => {
                let leading = input.get(..4).map_or(0, |word| {
                    u32::from_le_bytes(word.try_into().expect("4 bytes"))
                });
                Err(self.unmodeled(
                    format!("command {command} is not implemented"),
                    refuse!(
                        "SEP credential manager command is not implemented",
                        command,
                        input = input.len(),
                        leading = %format_args!("{leading:#x}")
                    ),
                ))
            }
        }
    }

    /// GetEnvironmentVariable (`Exec_ACMGetEnvironmentVariable`
    /// 0xfffffe000928948c): no input is -3, less than the u32 variable is
    /// -5, and bytes after it are not read. The output is the variable's
    /// data ([`Variables::get`]).
    fn environment_variable(&mut self, input: &[u8]) -> core::result::Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Err(BAD_PARAMETER.into());
        }
        let Some(word) = input.get(..4) else {
            return Err(SHORT_COMMAND.into());
        };
        let variable = u32::from_le_bytes(word.try_into().expect("4 bytes"));
        if variable == LOCKDOWN_MODE {
            // LDMCheckParity reads one byte: Lockdown Mode is off, so
            // enabling it does not survive a reboot.
            return Ok(vec![LOCKDOWN_OFF]);
        }
        let answer = self.variables.get(variable);
        answer.map_err(|refused| self.environment_refused(refused))
    }

    /// SetEnvironmentVariable (`Exec_ACMSetEnvironmentVariable`
    /// 0xfffffe0009289668). Command 24: no input is -3, less than the u32
    /// variable -5, and the rest is the data (none clears). Command 44: up
    /// to the data offset -5, another version -15, input shorter than its
    /// data -5, and a data length of 0 clears. The policy parameters only
    /// matter to variables with a policy, which [`Variables::set`] refuses.
    fn set_environment_variable(
        &mut self,
        extended: bool,
        input: &[u8],
    ) -> core::result::Result<(), Failure> {
        if input.is_empty() {
            return Err(BAD_PARAMETER.into());
        }
        let word = |at: usize| {
            input
                .get(at..at + 4)
                .map(|word| u32::from_le_bytes(word.try_into().expect("4 bytes")))
        };
        let (variable, data) = if extended {
            let (Some(variable), Some(version), Some(length)) = (word(0), word(4), word(8)) else {
                return Err(SHORT_COMMAND.into());
            };
            if input.len() < EXTENDED_DATA {
                return Err(SHORT_COMMAND.into());
            }
            if version != EXTENDED_VERSION {
                return Err(BAD_VERSION.into());
            }
            let Some(data) = input.get(EXTENDED_DATA..EXTENDED_DATA + length as usize) else {
                return Err(SHORT_COMMAND.into());
            };
            (variable, (length != 0).then_some(data))
        } else {
            let Some(variable) = word(0) else {
                return Err(SHORT_COMMAND.into());
            };
            let data = &input[4..];
            (variable, (!data.is_empty()).then_some(data))
        };
        let answer = self.variables.set(variable, data);
        answer.map_err(|refused| self.environment_refused(refused))
    }

    fn environment_refused(&mut self, refused: Refused) -> Failure {
        match refused {
            Refused::Acm(code) => code.into(),
            Refused::Unmodeled(variable, what) => self.unmodeled(
                Refused::line(variable, what),
                refuse!(
                    "SEP credential manager does not model this environment variable use",
                    variable,
                    what
                ),
            ),
        }
    }

    fn global(&mut self, what: &'static str) -> Failure {
        self.unmodeled(
            format!("the global credential set ({what}) is not modeled"),
            refuse!(
                "SEP credential manager does not model the global credential set",
                what
            ),
        )
    }

    fn create(
        &mut self,
        input: &[u8],
        non_auto_disposable: bool,
        tracked: bool,
        entropy: &mut dyn Entropy,
    ) -> core::result::Result<Vec<u8>, Failure> {
        // The session UID: CreateCredentialSet logs it and keeps it in the
        // set; nothing this model serves reads it.
        if input.len() != 4 {
            return Err(BAD_PARAMETER.into());
        }
        let pinned = self
            .sets
            .iter()
            .filter(|set| set.non_auto_disposable)
            .count();
        if non_auto_disposable && pinned >= NON_AUTO_DISPOSABLE_SETS {
            return Err(POOL_FULL.into());
        }
        let mut handle = NULL_HANDLE;
        let mut fresh = false;
        for _ in 0..HANDLE_TRIES {
            entropy.fill(&mut handle).map_err(Failure::Unmodeled)?;
            if handle != NULL_HANDLE
                && handle != GLOBAL_HANDLE
                && self.sets.iter().all(|set| set.handle != handle)
            {
                fresh = true;
                break;
            }
        }
        if !fresh {
            return Err(Failure::Unmodeled(refuse!(
                "SEP credential manager drew no fresh context handle"
            )));
        }
        if self.sets.len() >= SETS {
            // The least recently used auto-disposable set gives way. With
            // none, the reference deletes nothing and fails (inferred:
            // deleteCredentialSetEntry of no entry).
            let oldest = self
                .sets
                .iter()
                .enumerate()
                .filter(|(_, set)| !set.non_auto_disposable)
                .min_by_key(|(_, set)| set.used)
                .map(|(at, _)| at)
                .ok_or(BAD_PARAMETER)?;
            self.sets.remove(oldest);
        }
        let tracking = self.tracking % TRACKING_MODULUS + TRACKING_BASE;
        self.tracking = self.tracking.wrapping_add(1);
        self.uses += 1;
        self.sets.push(Set {
            handle,
            tracking,
            non_auto_disposable,
            externalized: false,
            used: self.uses,
            credentials: Vec::new(),
            data: Vec::new(),
        });
        let mut output = handle.to_vec();
        output.push(self.logging);
        if tracked {
            output.extend_from_slice(&tracking.to_le_bytes());
        }
        Ok(output)
    }

    fn position(&self, handle: &Handle) -> core::result::Result<usize, Failure> {
        self.sets
            .iter()
            .position(|set| set.handle == *handle)
            .ok_or(Failure::Acm(NO_CONTEXT))
    }

    /// The set of `handle`, now its most recent use.
    fn find(&mut self, handle: &Handle) -> core::result::Result<&mut Set, Failure> {
        if *handle == NULL_HANDLE {
            return Err(BAD_PARAMETER.into());
        }
        let at = self.position(handle)?;
        self.uses += 1;
        let set = &mut self.sets[at];
        set.used = self.uses;
        Ok(set)
    }

    fn add(&mut self, input: &[u8]) -> core::result::Result<Vec<u8>, Failure> {
        if input.len() < ADD_INPUT_MIN {
            return Err(BAD_PARAMETER.into());
        }
        let handle: Handle = input[..HANDLE_BYTES].try_into().expect("16 bytes");
        let header = &input[HANDLE_BYTES..HANDLE_BYTES + CREDENTIAL_HEADER];
        let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("4 bytes"));
        let (kind, domain, count, length) = (word(0), word(4), word(8), word(0x1c) as usize);
        if !(1..=0x17).contains(&kind) || domain >= 4 || count > 0x100 {
            return Err(BAD_PARAMETER.into());
        }
        if kind != PASSPHRASE_ENTERED {
            return Err(self.unmodeled(
                format!("adding credential type {kind} is not modeled"),
                refuse!(
                    "SEP credential manager does not add this credential type",
                    kind
                ),
            ));
        }
        let data_at = HANDLE_BYTES + CREDENTIAL_HEADER;
        if length != PASSPHRASE_DATA || input.len() < data_at + length + 4 {
            return Err(BAD_PARAMETER.into());
        }
        let data = &input[data_at..data_at + length];
        let passphrase = u32::from_le_bytes(data[4..8].try_into().expect("4 bytes")) as usize;
        if passphrase > PASSPHRASE_MAX {
            return Err(BAD_PARAMETER.into());
        }
        let scope = u32::from_le_bytes(
            input[data_at + length..data_at + length + 4]
                .try_into()
                .expect("4 bytes"),
        );
        if handle == NULL_HANDLE {
            return Err(BAD_PARAMETER.into());
        }
        if scope != SCOPE_CONTEXT || handle == GLOBAL_HANDLE {
            return Err(self.global("credential scope other than the context"));
        }
        let set = self.find(&handle)?;
        if set.credentials.len() >= CREDENTIALS_PER_SET {
            set.credentials.remove(0);
        }
        set.credentials.push(Credential {
            kind,
            data: Zeroizing::new(data.to_vec()),
        });
        Ok(Vec::new())
    }

    /// The slot of data type `kind`: -3 past the table; a type a provider
    /// makes is not modeled.
    fn slot(&mut self, kind: u32) -> core::result::Result<usize, Failure> {
        let &(largest, provided) = SLOTS.get(kind as usize).ok_or(BAD_PARAMETER)?;
        if provided {
            return Err(self.unmodeled(
                format!("context data type {kind}, which a provider makes, is not modeled"),
                refuse!(
                    "SEP credential manager does not model this context data type",
                    kind
                ),
            ));
        }
        Ok(largest)
    }

    /// The set of a storage command's `handle`.
    fn storage(&mut self, handle: &Handle) -> core::result::Result<&mut Set, Failure> {
        if *handle == GLOBAL_HANDLE {
            return Err(self.global("context data"));
        }
        self.find(handle)
    }

    fn parameters_unchecked(&mut self, count: u32) {
        if count != 0 {
            self.report(String::from(
                "context data parameters, such as an ACL or transport encryption, are not evaluated",
            ));
        }
    }

    /// ContextSetData: store `kind`'s data in the context, or clear it.
    fn set_data(&mut self, input: &[u8]) -> core::result::Result<(), Failure> {
        if input.len() < SET_DATA_HEAD {
            return Err(BAD_PARAMETER.into());
        }
        let handle: Handle = input[..HANDLE_BYTES].try_into().expect("16 bytes");
        let word = |at: usize| u32::from_le_bytes(input[at..at + 4].try_into().expect("4 bytes"));
        let (kind, length) = (word(HANDLE_BYTES), word(HANDLE_BYTES + 4) as usize);
        let data = input
            .get(SET_DATA_HEAD..SET_DATA_HEAD + length)
            .ok_or(BAD_PARAMETER)?;
        let count = policy::parameters(&input[SET_DATA_HEAD + length..])?;
        // The context first (`Storage_GetForContext`), then the slot.
        self.storage(&handle)?;
        let largest = self.slot(kind)?;
        if length > largest {
            return Err(TOO_LARGE.into());
        }
        self.parameters_unchecked(count);
        let set = self.storage(&handle)?;
        set.data.retain(|(item, _)| *item != kind);
        if !data.is_empty() {
            set.data.push((kind, Zeroizing::new(data.to_vec())));
        }
        Ok(())
    }

    /// ContextGetData: the context's data of a type, or its length.
    fn get_data(&mut self, input: &[u8]) -> core::result::Result<Vec<u8>, Failure> {
        if input.len() < GET_DATA_HEAD {
            return Err(BAD_PARAMETER.into());
        }
        let handle: Handle = input[..HANDLE_BYTES].try_into().expect("16 bytes");
        let word = u32::from_le_bytes(
            input[HANDLE_BYTES..HANDLE_BYTES + 4]
                .try_into()
                .expect("4 bytes"),
        );
        let (kind, property) = (word & 0xffff, word >> 16);
        let size_only = input[HANDLE_BYTES + 4] != 0;
        let count = policy::parameters(&input[GET_DATA_HEAD..])?;
        self.storage(&handle)?;
        self.slot(kind)?;
        if property != 0 {
            return Err(self.unmodeled(
                format!("context data property {property} is not modeled"),
                refuse!(
                    "SEP credential manager does not model this context data property",
                    property
                ),
            ));
        }
        self.parameters_unchecked(count);
        let set = self.storage(&handle)?;
        let data = set
            .data
            .iter()
            .find(|(item, _)| *item == kind)
            .map_or(&[][..], |(_, data)| &data[..]);
        Ok(if size_only {
            (data.len() as u32).to_le_bytes().to_vec()
        } else {
            data.to_vec()
        })
    }

    fn verify_policy(
        &mut self,
        version: u8,
        input: &[u8],
    ) -> core::result::Result<Vec<u8>, Failure> {
        let request = policy::Request::parse(input).map_err(Failure::Acm)?;
        let Some(policy) = policy::Policy::named(request.policy) else {
            let name = String::from_utf8_lossy(request.policy).into_owned();
            return Err(self.unmodeled(
                format!("policy {name} is not modeled"),
                refuse!("SEP credential manager does not model this policy", name),
            ));
        };
        if request.handle == GLOBAL_HANDLE {
            return Err(BAD_PARAMETER.into());
        }
        if request.parameters != 0 {
            self.report(String::from(
                "ACL parameters, such as credential age limits, are not evaluated",
            ));
        }
        let set = self.find(&request.handle)?;
        let passcode = set
            .credentials
            .iter()
            .any(|credential| credential.kind == PASSCODE_VALIDATED);
        let (satisfied, requirement) = match policy {
            policy::Policy::Biometrics => policy::biometrics(version),
            policy::Policy::Watch => policy::watch(),
            _ => policy::device_owner(policy, version, passcode),
        };
        if satisfied && !request.preflight {
            self.report(String::from(
                "credential usage counts are not kept: a PasscodeValidated credential lasts as long as its context",
            ));
        }
        let mut output = u32::from(satisfied).to_le_bytes().to_vec();
        output.extend_from_slice(&requirement);
        Ok(output)
    }
}

impl Link for Credentials {
    fn passphrase(&self, context: &Handle) -> Result<Zeroizing<Vec<u8>>> {
        let set = self
            .sets
            .iter()
            .find(|set| set.handle == *context)
            .ok_or(refuse!("SEP keybag verify's ACM secret names no context"))?;
        let credential = set
            .credentials
            .iter()
            .rev()
            .find(|credential| credential.kind == PASSPHRASE_ENTERED)
            .ok_or(refuse!(
                "SEP keybag verify's ACM context holds no entered passphrase"
            ))?;
        let length = u32::from_le_bytes(credential.data[4..8].try_into().expect("4 bytes"));
        Ok(Zeroizing::new(
            credential.data[8..8 + length as usize].to_vec(),
        ))
    }

    fn exists(&self, context: &Handle) -> bool {
        *context != NULL_HANDLE && self.sets.iter().any(|set| set.handle == *context)
    }

    fn passcode_validated(&mut self, context: &Handle) -> Result<()> {
        let set = self
            .sets
            .iter_mut()
            .find(|set| set.handle == *context)
            .ok_or(refuse!(
                "SEP keybag verify's ACM context was deleted before the verify ended"
            ))?;
        set.credentials
            .retain(|credential| credential.kind != PASSCODE_VALIDATED);
        if set.credentials.len() >= CREDENTIALS_PER_SET {
            set.credentials.remove(0);
        }
        set.credentials.push(Credential {
            kind: PASSCODE_VALIDATED,
            data: Zeroizing::new(vec![0; PASSCODE_VALIDATED_DATA]),
        });
        Ok(())
    }
}

fn handle_input(input: &[u8]) -> core::result::Result<Handle, Failure> {
    input.try_into().map_err(|_| Failure::Acm(BAD_PARAMETER))
}

/// Delete and externalize refuse the null and the global handle.
fn usable(handle: &Handle) -> core::result::Result<(), Failure> {
    if *handle == NULL_HANDLE || *handle == GLOBAL_HANDLE {
        return Err(BAD_PARAMETER.into());
    }
    Ok(())
}

/// Commands 4 and 9: the handle, a u32 credential type and a u32 scope.
fn type_and_scope(input: &[u8]) -> core::result::Result<(Handle, u32, u32), Failure> {
    if input.len() != TYPE_AND_SCOPE_INPUT {
        return Err(BAD_PARAMETER.into());
    }
    let word = |at: usize| u32::from_le_bytes(input[at..at + 4].try_into().expect("4 bytes"));
    Ok((
        input[..HANDLE_BYTES].try_into().expect("16 bytes"),
        word(16),
        word(20),
    ))
}
