use clap::{Args, Parser, crate_version};
use color_eyre::eyre::{Result, eyre};
use console::{Key, Style, Term};
use dialoguer::{FuzzySelect, Password, theme::ColorfulTheme};
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::{fs, path::PathBuf, process::exit, time::Duration};

use aegis_vault_utils::{Entry, EntryInfo, VaultFile};

mod terminal_state;
use terminal_state::TerminalState;

#[derive(Parser)]
#[clap(
    name = "aegis-rs",
    about = "OTP generator for Aegis vaults",
    version = crate_version!()
)]
struct Cli {
    #[clap(help = "Path to the vault file", env = "AEGIS_VAULT_FILE")]
    vault_file: PathBuf,
    #[clap(flatten)]
    password_input: PasswordInput,
    #[clap(flatten, help = "Filter by issuer name")]
    entry_filter: EntryFilter,
    #[clap(long, help = "Print to stdout in JSON")]
    json: bool,
    #[clap(
        long,
        help = "Group OTP digits",
        env = "AEGIS_DIGIT_GROUP_SIZE",
        default_value_t = 3
    )]
    digit_group_size: isize,
}

#[derive(Args)]
struct PasswordInput {
    #[clap(
        short,
        long,
        env = "AEGIS_PASSWORD_FILE",
        help = "Path to the password file"
    )]
    password_file: Option<PathBuf>,
    #[clap(
        long,
        env = "AEGIS_PASSWORD",
        help = "Password to unlock vault",
        conflicts_with = "password_file",
        hide_env_values = true
    )]
    password: Option<String>,
}

impl PasswordInput {
    fn get_password(&self) -> Result<String> {
        match (&self.password, &self.password_file) {
            (Some(password), None) => Ok(password.clone()),
            (None, Some(password_file)) => {
                let password = fs::read_to_string(password_file)?;
                Ok(password.trim().to_string())
            }
            _ => Password::with_theme(&ColorfulTheme::default())
                .with_prompt("Insert Aegis Password")
                .interact()
                .map_err(|e| eyre!("Failed to get password: {}", e)),
        }
    }
}

#[derive(Args)]
struct EntryFilter {
    #[clap(long, help = "Filter by entry issuer")]
    issuer: Option<String>,
    #[clap(long, help = "Filter by entry name")]
    name: Option<String>,
}

impl EntryFilter {
    fn matches(&self, entry: &Entry) -> bool {
        if let Some(issuer) = &self.issuer
            && !entry.issuer.to_lowercase().contains(&issuer.to_lowercase())
        {
            return false;
        }
        if let Some(name) = &self.name
            && !entry.name.to_lowercase().contains(&name.to_lowercase())
        {
            return false;
        }
        true
    }
}

#[derive(Debug, serde::Serialize)]
struct CalculatedOtp {
    issuer: String,
    name: String,
    otp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_time: Option<u64>,
}

fn print_otp_every_second(entry_info: &EntryInfo, otp_group_size: usize) -> Result<()> {
    let term = Term::stdout();
    term.hide_cursor()?;

    let (tx, rx) = mpsc::channel();

    // Spawn a thread to listen for key presses
    thread::spawn(move || {
        let term = Term::stdout();
        loop {
            if let Ok(key) = term.read_key()
                && key == Key::Escape
            {
                let _ = tx.send(());
                break;
            }
        }
    });

    let mut clipboard = arboard::Clipboard::new().ok();
    let mut otp_code = String::new();
    let mut last_remaining_time = 0;

    loop {
        match rx.try_recv() {
            Ok(_) | Err(TryRecvError::Disconnected) => {
                term.clear_last_lines(1)?;
                term.show_cursor()?;
                break;
            }
            Err(TryRecvError::Empty) => {}
        }

        let remaining_time = entry_info
            .remaining_time()
            .ok_or_else(|| eyre!("Entry does not have a time-based period"))?;
        if last_remaining_time < remaining_time {
            otp_code = entry_info.generate()?;
            if let Some(clipboard) = clipboard.as_mut() {
                clipboard.set_text(otp_code.clone())?;
            }
        }

        let style = match remaining_time {
            0..=5 => Style::new().red(),
            6..=15 => Style::new().yellow(),
            _ => Style::new().green(),
        };
        let line = style.bold().apply_to(format!(
            "{} ({}s left)",
            group_otp_digits(&otp_code, otp_group_size),
            remaining_time
        ));
        term.write_line(line.to_string().as_str())?;
        std::thread::sleep(Duration::from_millis(60));
        term.clear_last_lines(1)?;
        last_remaining_time = remaining_time;
    }

    Ok(())
}

fn group_otp_digits(otp: &str, otp_group_size: usize) -> String {
    if otp_group_size == 0 {
        return otp.to_string();
    }
    let mut result = String::with_capacity(otp.len() + otp.len() / otp_group_size);
    for (i, c) in otp.chars().enumerate() {
        if i > 0 && i % otp_group_size == 0 {
            result.push(' ');
        }
        result.push(c);
    }
    result
}

fn entries_to_json(entries: &[Entry]) -> Result<()> {
    let output: Vec<CalculatedOtp> = entries
        .iter()
        .map(|entry| {
            Ok(CalculatedOtp {
                issuer: entry.issuer.clone(),
                name: entry.name.clone(),
                otp: entry.generate_otp()?,
                remaining_time: entry.info.remaining_time(),
            })
        })
        .collect::<Result<Vec<CalculatedOtp>>>()?;
    if output.is_empty() {
        println!("No entries found");
    } else {
        println!("{}", serde_json::to_string_pretty(&output)?);
    }
    Ok(())
}

fn fuzzy_select(entries: &[Entry], otp_group_size: usize) -> Result<()> {
    // Snapshot terminal flags before anything modifies them, and register
    // a SIGTERM/SIGINT handler that restores them before exiting.
    let saved_state = TerminalState::save()?;
    ctrlc::set_handler(move || {
        let _ = saved_state.restore();
        let term = Term::stdout();
        let _ = term.clear_line();
        let _ = term.write_str("\r");
        let _ = term.show_cursor();
        exit(0);
    })?;

    let items: Vec<String> = entries
        .iter()
        .map(|entry| format!("{} ({})", entry.issuer.trim(), entry.name.trim()))
        .collect();
    loop {
        let selection = match FuzzySelect::with_theme(&ColorfulTheme::default())
            .items(&items)
            .default(0)
            .clear(true)
            .interact_opt()
        {
            Ok(selection) => selection,
            Err(_) => {
                // Exit on e.g. Ctrl+C
                let _ = Term::stdout().show_cursor();
                exit(0);
            }
        };
        match selection {
            Some(index) => {
                let entry_info = &entries.get(index).unwrap().info;
                print_otp_every_second(entry_info, otp_group_size)?;
            }
            None => {
                // Exit on Escape key
                exit(0);
            }
        }
    }
}

fn main() -> Result<()> {
    color_eyre::install()?;

    let args = Cli::parse();
    let digit_group_size = usize::try_from(args.digit_group_size)
        .ok()
        .filter(|&v| v > 0)
        .unwrap_or_else(|| {
            eprint!(
                "The OTP group size '{}' is not strictly positive",
                args.digit_group_size
            );
            exit(1);
        });
    let file_contents = match fs::read_to_string(&args.vault_file) {
        Ok(contents) => contents,
        Err(e) => {
            eprintln!("Failed to read vault file: {}", e);
            exit(1);
        }
    };
    let vault = match VaultFile::from_json(&file_contents) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Failed to parse vault: {}", e);
            exit(1);
        }
    };
    let db = match vault {
        VaultFile::Plain(db) => db,
        VaultFile::Encrypted(enc) => {
            let password = match args.password_input.get_password() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Failed to read password: {}", e);
                    exit(1);
                }
            };
            match enc.decrypt(&password) {
                Ok(db) => db,
                Err(e) => {
                    eprintln!("Failed to decrypt vault: {}", e);
                    exit(1);
                }
            }
        }
    };
    let entries = db
        .entries
        .into_iter()
        // Interactive live countdown currently applies to time-based OTP entries; --json supports all types
        .filter(|e| args.json || e.info.period().is_some())
        .filter(|e| args.entry_filter.matches(e))
        .collect::<Vec<Entry>>();

    if entries.is_empty() {
        println!("Found no matching entries based on filters and supported vault entries");
        return Ok(());
    }

    if args.json {
        entries_to_json(&entries)?;
    } else {
        fuzzy_select(&entries, digit_group_size)?;
    }

    Ok(())
}
