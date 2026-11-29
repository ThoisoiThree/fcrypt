use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::asym::cli::AssymEncryptArgs;
use crate::asym::{envelope, keys, pqc, sign};
use crate::error::{AppError, Result};
use crate::format::opaque;
use crate::sym::cleanup::TrackedTempFile;
use crate::sym::crypto::CryptoConfig;
use crate::sym::operation_paths::{resolved_name, OperationPaths};
use crate::sym::{input, pathing};

pub struct EncryptOutcome {
    pub output: PathBuf,
    pub keys_dir: PathBuf,
    pub generated_recipient_public: Option<PathBuf>,
    pub generated_recipient_secret: Option<PathBuf>,
    pub generated_signer_public: Option<PathBuf>,
    pub generated_signer_secret: Option<PathBuf>,
    pub detached_signature: Option<PathBuf>,
}

/// Register all known paths, including the detached signature and named keyset.
/// Returns true when an explicit path designates the signer being created.
pub fn plan_paths(
    paths: &mut OperationPaths,
    input: &Path,
    output: &Path,
    recipient: Option<&Path>,
    sign: bool,
    sign_key: Option<&Path>,
    new_keys: Option<&keys::GeneratedKeyPair>,
) -> Result<bool> {
    paths.files(input, output)?;
    if sign || sign_key.is_some() {
        paths.output(&envelope::detached_signature_path(output)?)?;
    }
    let mut staged_signer_requested = false;
    if let Some(keys) = new_keys {
        for path in keys.paths() {
            paths.output(path)?;
        }
        if let Some(path) = sign_key {
            staged_signer_requested = !path.try_exists()?
                && resolved_name(path)? == resolved_name(&keys.signing_secret_path)?;
        }
    }
    paths.credential(recipient, "recipient key")?;
    if !staged_signer_requested {
        paths.credential(sign_key, "signing key")?;
    }
    Ok(staged_signer_requested)
}

pub fn encrypt_file<F>(
    args: &AssymEncryptArgs,
    config: &CryptoConfig,
    on_progress: F,
) -> Result<EncryptOutcome>
where
    F: FnMut(u64),
{
    encrypt_file_impl(args, None, config, on_progress)
}

/// Create an identity and publish its keys together with the encrypted file.
/// Key overwrite permission is independent of ciphertext/signature permission.
pub fn encrypt_file_with_new_identity<F>(
    args: &AssymEncryptArgs,
    name: &str,
    overwrite_keys: bool,
    config: &CryptoConfig,
    on_progress: F,
) -> Result<EncryptOutcome>
where
    F: FnMut(u64),
{
    if args.recipient_public.is_some() {
        return Err(AppError::InvalidArgument(
            "a new identity cannot be combined with an existing recipient".to_string(),
        ));
    }
    encrypt_file_impl(args, Some((name, overwrite_keys)), config, on_progress)
}

fn encrypt_file_impl<F>(
    args: &AssymEncryptArgs,
    new_identity: Option<(&str, bool)>,
    config: &CryptoConfig,
    on_progress: F,
) -> Result<EncryptOutcome>
where
    F: FnMut(u64),
{
    pqc::ensure_enabled()?;
    let output = args
        .output
        .clone()
        .map(Ok)
        .unwrap_or_else(|| pathing::asym_encryption_output_path(&args.input))?;
    let keys_dir = args
        .keys_dir
        .clone()
        .map(Ok)
        .unwrap_or_else(|| pathing::asym_default_keys_dir_for_plain_input(&args.input))?;

    let named_keys = new_identity
        .map(|(name, _)| keys::GeneratedKeyPair::named(&keys_dir, name))
        .transpose()?;
    let mut paths = OperationPaths::default();
    let staged_signer_requested = plan_paths(
        &mut paths,
        &args.input,
        &output,
        args.recipient_public.as_deref(),
        args.sign,
        args.sign_key.as_deref(),
        named_keys.as_ref(),
    )?;
    if output.exists() && !args.force {
        return Err(AppError::OutputExists(output));
    }

    // Open the input before generating keys. Keys remain staged until every
    // output, including the detached signature, is ready to commit.
    let (input_file, plaintext_len) = input::open_regular_file(&args.input)?;
    // opaque owns a zeroizing plaintext chunk buffer. Reading directly from
    // the file avoids retaining another plaintext copy in BufReader.
    let mut reader = input_file;
    let mut staged_files = Vec::new();
    let mut generated_recipient_public = None;
    let mut generated_recipient_secret = None;
    let mut generated_signer_public = None;
    let mut generated_signer_secret = None;
    let mut identity_signer = None;
    let recipient = if let Some((name, overwrite_keys)) = new_identity {
        let prepared = keys::prepare_named_key_pair_files(&keys_dir, name, None, overwrite_keys)?;
        generated_recipient_public = Some(prepared.paths.recipient_public_path);
        generated_recipient_secret = Some(prepared.paths.recipient_secret_path);
        generated_signer_public = Some(prepared.paths.signing_public_path);
        generated_signer_secret = Some(prepared.paths.signing_secret_path);
        identity_signer = Some(prepared.signer);
        staged_files.extend(prepared.staged_files);
        prepared.recipient
    } else if let Some(path) = &args.recipient_public {
        keys::read_recipient_public_key(path)?
    } else {
        let (generated, files) = keys::prepare_recipient_key_files(&keys_dir)?;
        paths.output(&generated.public_path)?;
        paths.output(&generated.secret_path)?;
        staged_files.extend(files);
        generated_recipient_public = Some(generated.public_path);
        generated_recipient_secret = Some(generated.secret_path);
        generated.public
    };

    let chunk_size = config.chunk_size.max(1);
    let chunk_size_u64 = u64::try_from(chunk_size).map_err(|_| AppError::InputTooLarge)?;
    if chunk_count(plaintext_len, chunk_size_u64)? == 0 {
        return Err(AppError::InputTooLarge);
    }

    let signer = match args.sign_key.as_deref() {
        Some(path) if !staged_signer_requested => Some(keys::read_signing_secret_key(path)?),
        _ if !args.sign && !staged_signer_requested => None,
        _ => match identity_signer {
            Some(signer) => Some(signer),
            None => {
                let (generated, files) = keys::prepare_signing_key_files(&keys_dir)?;
                paths.output(&generated.public_path)?;
                paths.output(&generated.secret_path)?;
                staged_files.extend(files);
                generated_signer_public = Some(generated.public_path);
                generated_signer_secret = Some(generated.secret_path);
                Some(generated.secret)
            }
        },
    };
    let detached_signature = if signer.is_some() {
        Some(envelope::detached_signature_path(&output)?)
    } else {
        None
    };
    if let Some(path) = &detached_signature {
        if path.exists() && !args.force {
            return Err(AppError::OutputExists(path.clone()));
        }
    }

    let output_dir = envelope::output_parent_dir(&output);
    fs::create_dir_all(&output_dir)?;
    let mut temp_output = TrackedTempFile::new_in(&output_dir)?;
    {
        let writer_capacity = chunk_size
            .checked_add(opaque::TAG_LEN)
            .ok_or(AppError::InputTooLarge)?
            .max(64 * 1024);
        let mut writer = BufWriter::with_capacity(writer_capacity, temp_output.as_file_mut());
        opaque::encrypt_pqc_stream_with_signer(
            &mut reader,
            &mut writer,
            plaintext_len,
            &recipient,
            signer.as_ref().map(|signer| signer.key_id.as_str()),
            config,
            on_progress,
        )?;
        writer.flush()?;
    }
    temp_output.as_file_mut().sync_all()?;
    let prepared_signature = if let Some(signer) = signer.as_ref() {
        let ciphertext_len = temp_output.as_file().metadata()?.len();
        Some(sign::create_detached_signature_from_reader(
            temp_output.as_file_mut(),
            ciphertext_len,
            signer,
        )?)
    } else {
        None
    };
    staged_files.push(envelope::StagedFile::new(temp_output, &output));
    if let (Some(signature), Some(detached_signature)) =
        (prepared_signature.as_ref(), detached_signature.as_ref())
    {
        staged_files.push(sign::stage_detached_signature(
            signature,
            detached_signature,
        )?);
    }
    envelope::persist_staged_files(staged_files, args.force)?;

    Ok(EncryptOutcome {
        output,
        keys_dir,
        generated_recipient_public,
        generated_recipient_secret,
        generated_signer_public,
        generated_signer_secret,
        detached_signature,
    })
}

fn chunk_count(plaintext_len: u64, chunk_size: u64) -> Result<u64> {
    if chunk_size == 0 {
        return Err(AppError::InvalidChunkSize);
    }
    if plaintext_len == 0 {
        return Ok(1);
    }
    Ok(plaintext_len / chunk_size + u64::from(plaintext_len % chunk_size != 0))
}
