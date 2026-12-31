use crate::errors::LitError;
use crate::response::{BatchOperationResult, BatchResponse, BatchTransactionOutcome};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::io::{self, BufRead};

#[derive(Deserialize)]
#[serde(
    tag = "command",
    content = "args",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Operation {
    Add {
        files: Vec<String>,
    },
    Commit {
        message: String,
        author: Option<String>,
    },
    Status {},
    Branch {
        name: Option<String>,
        #[serde(default)]
        delete: bool,
        #[serde(default)]
        all: bool,
    },
    Checkout {
        target: String,
        #[serde(default)]
        create: bool,
    },
    Log {
        count: Option<usize>,
        #[serde(default)]
        oneline: bool,
    },
    Snapshot {
        message: String,
        author: Option<String>,
        metadata: Option<Value>,
    },
    Diff {
        #[serde(default)]
        staged: bool,
        #[serde(default)]
        stat: bool,
        #[serde(default)]
        word_diff: bool,
        ref1: Option<String>,
        ref2: Option<String>,
    },
    Show {
        object: String,
    },
    Search {
        query: String,
        #[serde(default)]
        messages: bool,
        metadata: Option<String>,
        max_results: Option<usize>,
    },
    Verify {},
    Blame {
        file: String,
    },
    Reflog {
        ref_name: Option<String>,
        count: Option<usize>,
    },
}

fn allowed_arg_keys(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "add" => &["files"],
        "commit" => &["message", "author"],
        "status" | "verify" => &[],
        "branch" => &["name", "delete", "all"],
        "checkout" => &["target", "create"],
        "log" => &["count", "oneline"],
        "snapshot" => &["message", "author", "metadata"],
        "diff" => &["staged", "stat", "word_diff", "ref1", "ref2"],
        "show" => &["object"],
        "search" => &["query", "messages", "metadata", "max_results"],
        "blame" => &["file"],
        "reflog" => &["ref_name", "count"],
        _ => return None,
    })
}

pub fn execute(atomic: bool, dry_run: bool) -> Result<BatchResponse, LitError> {
    execute_lines(io::stdin().lock(), atomic, dry_run, false)
}

pub fn execute_with_rollback(dry_run: bool) -> Result<BatchResponse, LitError> {
    execute_lines(io::stdin().lock(), false, dry_run, true)
}

fn execute_lines(
    input: impl BufRead,
    atomic: bool,
    dry_run: bool,
    rollback: bool,
) -> Result<BatchResponse, LitError> {
    let ctx = crate::context::RepoContext::discover()?;
    let root = ctx.root.clone();
    // Read the complete request before running its first operation.
    let lines = input
        .lines()
        .enumerate()
        .map(|(index, line)| line.map(|line| (index + 1, line)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| LitError::io(format!("Read batch input: {e}")))?;
    if lines.iter().all(|(_, input)| input.trim().is_empty()) {
        return Err("Provide at least one JSONL batch operation on stdin".into());
    }
    let transaction = (rollback && !dry_run)
        .then(|| super::transaction::BatchTransaction::begin(&root))
        .transpose()?;
    let locked_ctx = transaction.as_ref().map(|_| &ctx);
    let mut results = Vec::new();
    let mut succeeded = 0;
    let mut failed = 0;

    for (line, input) in lines {
        if input.trim().is_empty() {
            continue;
        }

        let mut result = BatchOperationResult {
            index: results.len(),
            line,
            command: String::new(),
            status: "ok".into(),
            result: None,
            error: None,
            error_code: None,
        };
        let parsed = parse_operation(&input, &mut result.command);
        if (atomic || (rollback && !dry_run)) && failed != 0 {
            result.status = "skipped".into();
            result.error = Some("Skipped after a prior operation failed".into());
        } else {
            let outcome = parsed
                .map_err(|message| ("INVALID_BATCH_OPERATION", message))
                .and_then(|operation| {
                    if rollback && !operation.supports_rollback() {
                        Err((
                            "BATCH_OPERATION_NOT_ROLLBACK_SAFE",
                            "Batch rollback supports add, commit, snapshot, status, log, diff, show, search, verify, blame, reflog, and branch listing".into(),
                        ))
                    } else if dry_run {
                        Ok(serde_json::json!({"dry_run": true}))
                    } else {
                        apply(operation, &ctx, locked_ctx)
                            .map_err(|error| (error.error_code(), error.user_message().into_owned()))
                    }
                });
            match outcome {
                // Verification returns a report even on failure. Keep the report
                // while applying the same failure semantics as standalone verify.
                Ok(value) if !dry_run && result.command == "verify" && value["valid"] != true => {
                    failed += 1;
                    result.status = "error".into();
                    result.error_code = Some(crate::errors::ErrorCode::RepoCorrupt.as_str().into());
                    result.error = Some("Repository verification failed".into());
                    result.result = Some(value);
                }
                Ok(value) => {
                    succeeded += 1;
                    result.result = Some(value);
                }
                Err((code, message)) => {
                    failed += 1;
                    result.status = "error".into();
                    result.error = Some(message);
                    result.error_code = Some(code.into());
                }
            }
        }
        results.push(result);
    }

    let transaction = if let Some(transaction) = transaction {
        let abort = failed != 0;
        transaction.finish(abort)?;
        if abort {
            for result in results.iter_mut().filter(|result| result.status == "ok") {
                result.status = "rolled_back".into();
                result.result = None;
            }
            succeeded = 0;
            Some(BatchTransactionOutcome::RolledBack)
        } else {
            Some(BatchTransactionOutcome::Committed)
        }
    } else {
        rollback.then_some(BatchTransactionOutcome::DryRun)
    };

    Ok(BatchResponse {
        total: results.len(),
        succeeded,
        failed,
        atomic,
        dry_run,
        transaction,
        results,
    })
}

fn parse_operation(input: &str, command: &mut String) -> Result<Operation, String> {
    let mut fields = serde_json::from_str::<Map<String, Value>>(input)
        .map_err(|_| "Expected a JSON object on this line".to_owned())?;
    let (name, args) = match (fields.remove("command"), fields.remove("op")) {
        (Some(name), None) => {
            let args = fields
                .remove("args")
                .unwrap_or_else(|| Value::Object(Map::new()));
            if !fields.is_empty() {
                return Err(
                    "Unexpected top-level keys alongside 'command'; nest arguments under 'args'"
                        .into(),
                );
            }
            (name, args)
        }
        (None, Some(name)) => (name, Value::Object(fields)),
        _ => return Err("Provide one command field, or use the flat op form".into()),
    };
    let name = name.as_str().ok_or("Command must be a string")?;
    name.clone_into(command);
    let Some(arg_map) = args.as_object() else {
        return Err("The args field must be a JSON object".into());
    };
    if let Some(allowed) = allowed_arg_keys(name) {
        if let Some(unknown) = arg_map.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!(
                "Unknown argument '{unknown}' for batch command '{name}'"
            ));
        }
    }
    let operation = serde_json::from_value::<Operation>(serde_json::json!({
        "command": name,
        "args": args,
    }))
    .map_err(|error| {
        // Deserialization may include the supplied value. Avoid echoing arguments.
        if error.to_string().starts_with("unknown variant") {
            "Unknown batch command".to_owned()
        } else {
            "Missing or invalid command arguments. See the command schema.".to_owned()
        }
    })?;
    if matches!(&operation, Operation::Add { files } if files.is_empty() || files.iter().any(|path| path.is_empty()))
    {
        return Err("Add requires a non-empty files array of non-empty paths".into());
    }
    if matches!(
        &operation,
        Operation::Diff {
            ref1: None,
            ref2: Some(_),
            ..
        }
    ) {
        return Err("Diff 'ref2' requires 'ref1'".into());
    }
    if matches!(&operation, Operation::Show { object } if object.trim().is_empty()) {
        return Err("Show requires a non-empty object reference".into());
    }
    if matches!(&operation, Operation::Search { query, .. } if query.is_empty()) {
        return Err("Search requires a non-empty query".into());
    }
    if matches!(&operation, Operation::Blame { file } if file.trim().is_empty()) {
        return Err("Blame requires a non-empty file path".into());
    }
    Ok(operation)
}

impl Operation {
    fn supports_rollback(&self) -> bool {
        !matches!(
            self,
            Self::Checkout { .. }
                | Self::Branch { name: Some(_), .. }
                | Self::Branch { delete: true, .. }
        )
    }
}

fn apply(
    operation: Operation,
    ctx: &crate::context::RepoContext,
    locked_ctx: Option<&crate::context::RepoContext>,
) -> Result<Value, LitError> {
    use crate::commands;
    let value = match operation {
        Operation::Add { files } => serde_json::to_value(match locked_ctx {
            Some(lctx) => commands::add::execute_locked_in(lctx, files)?,
            None => commands::add::execute_in(ctx, files)?,
        }),
        Operation::Commit { message, author } => serde_json::to_value(match locked_ctx {
            Some(lctx) => commands::commit::execute_locked(&lctx.root, message, author)?,
            None => commands::commit::execute_in(ctx, message, author)?,
        }),
        Operation::Status {} => serde_json::to_value(commands::status::execute_in(ctx)?),
        Operation::Branch { name, delete, all } => {
            serde_json::to_value(commands::branch::execute(name, delete, all)?)
        }
        Operation::Checkout { target, create } => {
            serde_json::to_value(commands::checkout::execute(target, create)?)
        }
        Operation::Log { count, oneline } => {
            serde_json::to_value(commands::log::execute(count.unwrap_or(10), oneline)?)
        }
        Operation::Snapshot {
            message,
            author,
            metadata,
        } => serde_json::to_value(match locked_ctx {
            Some(lctx) => {
                commands::snapshot::execute_locked(&lctx.root, message, author, metadata)?
            }
            None => commands::snapshot::execute(message, author, metadata)?,
        }),
        Operation::Diff {
            staged,
            stat,
            word_diff,
            ref1,
            ref2,
        } => serde_json::to_value(commands::diff::execute(
            staged, stat, word_diff, ref1, ref2,
        )?),
        Operation::Show { object } => serde_json::to_value(commands::show::execute(object)?),
        Operation::Search {
            query,
            messages,
            metadata,
            max_results,
        } => serde_json::to_value(commands::search::execute(
            query,
            messages,
            metadata,
            max_results.unwrap_or(100),
        )?),
        Operation::Verify {} => serde_json::to_value(commands::verify::execute()?),
        Operation::Blame { file } => serde_json::to_value(commands::blame::execute(file)?),
        Operation::Reflog { ref_name, count } => {
            serde_json::to_value(commands::reflog::execute(ref_name, count.unwrap_or(20))?)
        }
    };
    value.map_err(|e| e.to_string().into())
}
