/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */
use std::sync::Once;

use hashcat_sys::{Bridge, BridgeParams, HashRecord, Outputs, hashcat_bridge};

use crate::{Expr, eval::EvalContext, parse};

/// A bridge that evaluates an expression given on the command line, instead of a fixed algorithm.
pub struct DynamicHash {
    expression: String,
    ast: Expr,
}

/// One unit's evaluation context, and the salt it was last bound to.
///
/// Binding the salt is not free and a batch usually names the same one for every candidate, so it is
/// rebound only when the salt changes, which is what an association attack makes happen per candidate.
pub struct ThreadState {
    context: EvalContext,
    salt: Option<Vec<u8>>,
}

impl Default for ThreadState {
    fn default() -> ThreadState {
        ThreadState {
            context: EvalContext::new(),
            salt: None,
        }
    }
}

impl ThreadState {
    fn bind(&mut self, salt: &[u8]) {
        self.context = EvalContext::new();
        self.context.set_var("s", salt);

        // A salt names as many of s1..sn as it has parts, and one the next salt does not name would
        // keep the value the last one left.

        if salt.contains(&b'*') {
            for (i, part) in salt.split(|&b| b == b'*').enumerate() {
                self.context.set_var(format!("s{}", i + 1), part);
            }
        }

        self.salt = Some(salt.to_vec());
    }
}

// An expression that fails to evaluate fails for every candidate, so the launch fails and stops the run.
// The reason is said once and not once per unit, so the unwind does not run the panic hook.

static REPORTED: Once = Once::new();

impl Bridge for DynamicHash {
    type ThreadState = ThreadState;

    fn init(params: BridgeParams) -> DynamicHash {
        let expression = params.get(2).unwrap_or_default();

        match parse::parse(expression) {
            Ok(ast) => DynamicHash {
                expression: expression.to_string(),
                ast,
            },
            Err(e) => panic!("failed to parse --bridge-parameter2 value: {e}"),
        }
    }

    fn info(&self) -> Option<String> {
        Some(self.expression.clone())
    }

    fn calc_hash(
        &self,
        state: &mut ThreadState,
        password: &[u8],
        record: &HashRecord,
        out: &mut Outputs,
    ) {
        if state.salt.as_deref() != Some(record.salt) {
            state.bind(record.salt);
        }

        state.context.set_var("p", password);

        match state.context.eval(&self.ast) {
            Ok(hash) => out.push(&hash),
            Err(e) => {
                REPORTED.call_once(|| eprintln!("bridge: {e}"));

                std::panic::resume_unwind(Box::new(()));
            }
        }
    }
}

hashcat_bridge!(DynamicHash);

#[cfg(test)]
mod test {
    use super::*;
    use hashcat_sys::{hash_one, md4_words};

    /// A candidate is hashed with the expression, and one that fails to evaluate fails the launch.

    #[test]
    fn the_bridge_evaluates_the_expression() {
        let record = HashRecord { salt: b"salt" };

        let bridge = DynamicHash {
            expression: "md5($s.$p)".to_string(),
            ast: parse::parse("md5($s.$p)").unwrap(),
        };

        assert_eq!(
            hash_one(&bridge, &mut ThreadState::default(), b"hashcat", record),
            [md4_words(b"d12052308c473c05d262dada6cf5b9ca")]
        );

        let bridge = DynamicHash {
            expression: "$s2".to_string(),
            ast: parse::parse("$s2").unwrap(),
        };

        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hash_one(&bridge, &mut ThreadState::default(), b"hashcat", record)
        }));

        assert!(failed.is_err());
    }

    /// A salt that has fewer parts than the one before it must not keep the extra ones.

    #[test]
    fn the_salt_variables_follow_the_salt() {
        let ast = parse::parse("$s2").unwrap();

        let mut state = ThreadState::default();

        state.bind(b"one*two");

        assert_eq!(state.context.eval(&ast).unwrap(), b"two");

        state.bind(b"three");

        assert!(state.context.eval(&ast).is_err());
    }
}
