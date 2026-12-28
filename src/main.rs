use chrono::{Datelike, NaiveDate, NaiveTime, Utc};
use clap::builder::styling::{self, AnsiColor};
use clap::Parser;
use clap::CommandFactory;
use clap::FromArgMatches;
use std::collections::HashSet;
use indexmap::IndexMap;
use notify::event::{AccessKind, AccessMode};
extern crate atty;
use core::time;
use std::ffi::OsStr;
use std::fmt::{self, Debug};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;
use std::{fs, thread, usize};
use std::io::Seek;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use notify::{EventKind, RecursiveMode, Watcher};
use std::{path::Path, sync::Arc};
use colored::*;
use which::which;
use std::str::Split;
use regex::Regex;
use ctrlc;


const CDR_PACKAGE_LIMIT: u8 = 25;

const STYLES: styling::Styles = styling::Styles::styled()
    .header(AnsiColor::Yellow.on_default())
    .usage(AnsiColor::Green.on_default())
    .literal( AnsiColor::Green.on_default())
    .placeholder(AnsiColor::Cyan.on_default());

static SHOULD_STOP: once_cell::sync::Lazy<Arc<AtomicBool>> = once_cell::sync::Lazy::new(|| Arc::new(AtomicBool::new(false)));


/// A command-line tool to parse and filter CDRs from Cirpack grnti log files. Supports preliminary filtering using the extremely fast `ripgrep`.
/// 
/// DESCRIPTION
///   This tool currently supports the Following CDR Cirpack Packages: Basic-Package, Call-ID-Package, RTP-Package, Codecs-Package, Forking-Package
///   
///   When no RG_PATTERN is provided (or using stdin as input), every single line in every file is parsed, filtered and (if filters match) printed.
///   With large quantities of CDRs this process is quite slow. To mitigate this, when the RG_PATTERN argument is provided (only works with INPUT_FILE) 
///   all the files are first searched by `ripgrep` (faster version of grep) using the RegEx pattern RG_PATTERN to find relevant lines. After this only 
///   the output of `ripgrep` is parsed and filtered by all the flags given to this program.
///   
///   Thus, is would be best to use the RG_PATTERN as a general loose preliminary filter, before using the rest of the flags to narrow down the output.
///   
///   Note that `ripgrep` searches through the raw lines (--raw), not the parsed & prettified output.
/// 
///   Most flags can take more than one value, these can be separated either by a colon `,` or a whitespace ` `
///   For flags that take a number range or greater/less-than symbols, make sure to use quotes (like --bytes-received ">0"), otherwise the terminal 
///   will try to write the output of the command to a file called "0". 
///   
/// EXAMPLES
///   `cgrep /home/log/grnti`  : print all CDRs contained in the file and highlight important values by color
///   `cgrep /home/log/grnti -F IB --from "0471001122"`  : search through all CDRs in the file, but only print CDRs with the "IB" Flag and where the From-Number is "0471001122"
///   `cgrep "0471221100" /archive/grnti_202501* -F "IB" -C "486"`  : search for "0471221100" in all files and only print CDRs with the "IB" Flag and the (SIP) Release-Cause "486" (User busy)
#[derive(Parser, Debug, Clone)]
#[command(author="Benjamin H.", version=env!("CARGO_PKG_VERSION"), about, verbatim_doc_comment, override_usage="cgrep [RG_PATTERN] [INPUT_FILE] [OPTIONS]",styles=STYLES)]
struct Args {

    /// RegEx pattern with which CDRs are filtered before being parsed & filtered (read extended --help description)
    /// 
    ///   This creates a preliminary faster filter before any other flags are considered and only works when used in conjunction with INPUT_FILE. 
    ///   When this argument is given, a `ripgrep` (faster version of grep) is performed using this RegEx pattern before the results are parsed, filtered, colored and output.
    ///   This allows for much greater searching speeds, since this alleviates the need to parse every single CDR.
    #[arg(verbatim_doc_comment)]
    rg_pattern: Option<String>,

    /// Path of grnti Log-file/s containing CDRs
    input_file: Option<Vec<PathBuf>>,

    /// Follow growing Files; similar to `tail -f`
    /// 
    ///   Hot-reloads deleted and recreated / moved files. Useful with grnti Symlink when monitoring, since it gets archived (moved) once every 10 minutes.
    #[arg(short, long, verbatim_doc_comment)]
    follow: bool,


    /// Join Filters with OR; Default: AND
    #[arg(long = "OR", verbatim_doc_comment)]
    or_filter: bool,

    /// Exclude CDRs matching the Filters after the --NOT Parameter
    /// 
    ///   Inverts the logic of filters coming after it. 
    ///   When Using the same Flag multiple times only the first use will be considered.
    ///   Example: -n 0471139 --NOT --anon -C ok    maches numbers starting with "0471139" but ignores anonymous calls and calls with release code 16 / ok.
    #[arg(long = "NOT", verbatim_doc_comment)]
    not_filter: bool,


    /// Filter CDRs by Flag (PC, IB etc.)
    #[arg(short='F', long, num_args=1.., value_delimiter=',')]
    flag: Option<Vec<String>>,

    /// Filter CDRs by Direction, only incoming calls
    #[arg(long="in")]
    incoming: bool,

    /// Filter CDRs by Direction, only outgoing calls
    #[arg(long="out")]
    outgoing: bool,

    /// Filter CDRs by Date (-d 26/04_30/04)
    /// 
    ///   Pass one date value or two date value, separated by an underscore `_`, . Like '-d 26/04/2025' or '-d 26/04_30/04' or '-d _30'.
    ///   A Date has to be formatted in one of the following Ways: '26', '26/4' or '26/04/2025', so DAY/MONTH/YEAR.
    ///   Not providing a value on one side filters from/to the beginning/end to/from the given date.
    #[arg(short, long, value_delimiter='_', verbatim_doc_comment)]
    date: Option<Vec<String>>,

    /// Filter CDRs by Time (-t 12:48_13:25)
    /// 
    ///   Pass two time values separated by an underscore `_`. Like '-t 12:48_13:25' or '-t _15:37'.
    ///   A Time has to be formatted in one of the following Ways: '13', '13:07' or '13:07:21', so HOURS:MINUTES:SECONDS.
    ///   Not providing a value on one side filters from/to the beginning/end to/from the given time.
    #[arg(short, long, value_delimiter='_', verbatim_doc_comment)]
    time: Option<Vec<String>>,

    /// Filter CDRs by total call duration (X, <X, >=X, "X-Y")
    #[arg(short='D', long, num_args=1.., value_delimiter=',')]
    duration: Option<Vec<String>>,

    /// Filter CDRs by Presentation Type (Anonymous)
    #[arg(long = "anon")]
    anonymous: bool,

    /// Filter CDRs by number (From, To & additional From, To)
    /// 
    ///   Filters using "contains" (works with/around c60 numbers)
    ///   Example: -n "471064"    matches "0471064500", "390471064400" and even "39c600526380471064500"
    #[arg(short, long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    number: Option<Vec<String>>,

    /// Filter CDRs by From-number
    /// 
    ///   Filters using "contains" (works with/around c60 numbers)
    ///   Example: --from "471064"    matches "0471064500", "390471064400" and even "39c600526380471064500"
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    from: Option<Vec<String>>,

    /// Filter CDRs by To-number
    /// 
    ///   Filters using "contains" (works with/around c60 numbers)
    ///   Example: --to "471064"    matches "0471064500", "390471064400" and even "39c600526380471064500"
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    to: Option<Vec<String>>,

    /// Filter CDRs by Additional From-number
    /// 
    ///   Filters using "contains" (works with/around c60 numbers)
    ///   Example: --addfrom "471064"    matches "0471064500", "390471064400" and even "39c600526380471064500"
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    addfrom: Option<Vec<String>>,

    /// Filter CDRs by Additional To-number
    /// 
    ///   Filters using "contains" (works with/around c60 numbers)
    ///   Example: --addto "471064"    matches "0471064500", "390471064400" and even "39c600526380471064500"
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    addto: Option<Vec<String>>,


    /// Filter CDRs by Release location
    /// 
    ///   Filters using "exact match" i.e. '==' 
    ///   Example: -L "CD,L"    matched CDRs release by the CalledParty or by the Local System
    #[arg(short='L', long="location", num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    release_location: Option<Vec<String>>,

    /// Filter CDRs by Release cause 
    /// 
    ///   Filters using "starts_with" 
    ///   Example: -C "5,4,30"    matches all 5xx, 4xx and 30x Codes
    #[arg(short='C', long="cause", num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    release_cause: Option<Vec<String>>,


    /// Filter CDRs by incoming or outgoing Trunk
    /// 
    ///   Filters using "starts_with"
    ///   Example: --trunk "bolzano"    matches Trunks "bolzano_diretta", "bolzano_reverse", etc. 
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    trunk: Option<Vec<String>>,

    /// Filter CDRs by incoming Trunk
    /// 
    ///   Filters using "starts_with"
    ///   Example: --trunk_in "bolzano"    matches Trunks "bolzano_diretta", "bolzano_reverse", etc. 
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    trunk_in: Option<Vec<String>>,

    /// Filter CDRs by outgoing Trunk
    /// 
    ///   Filters using "starts_with"
    ///   Example: --trunk_out "bolzano"    matches Trunks "bolzano_diretta", "bolzano_reverse", etc. 
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    trunk_out: Option<Vec<String>>,

    
    /// Filter CDRs by Call-ID
    /// 
    ///   Filters using "contains"
    ///   Example: -c "EI-00134121"    matches "16908-EI-00134121-7399a9c21"
    #[arg(short, long = "cid", num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    call_id: Option<Vec<String>>,


    /// Filter CDRs by the duration of the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    rtp_duration: Option<Vec<String>>,

    /// Filter CDRs by the amount of lost Packets in the RTP Session (X, "<X", ">=X", "X-Y", ">10%", 10%-20%) 
    /// 
    ///   The value of “lost packets” includes both the “un-received” packets and the packets that could NOT be sent (disconnected link)
    ///   The calculation of un-received packets is based on checking RTP sequences. If a sequence is wrong, it's considered as an error. 
    ///   The Percentage of lost Packets (only displayed in -R mode) is calculated like this: pLost / (pReceived + pLost)
    #[arg(long, num_args=1.., value_delimiter=',', verbatim_doc_comment)]
    packets_lost: Option<Vec<String>>,

    /// Filter CDRs by the average Jitter of Packets in the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    avg_jitter: Option<Vec<String>>,

    /// Filter CDRs by the average Delay of Packets in the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    avg_delay: Option<Vec<String>>,

    /// Filter CDRs by the amount of received Bytes in the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    bytes_received: Option<Vec<String>>,

    /// Filter CDRs by the amount of sent Bytes in the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    bytes_sent: Option<Vec<String>>,

    /// Filter CDRs by the amount of received Packets in the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    packets_received: Option<Vec<String>>,

    /// Filter CDRs by the amount of sent Packets in the RTP Session (X, "<X", ">=X", "X-Y")
    #[arg(long, num_args=1.., value_delimiter=',')]
    packets_sent: Option<Vec<String>>,


    /// Filter CDRs by Packages it contains (Z, O, V, etc.)
    #[arg(long = "haspkg", num_args=1.., value_delimiter=',')]
    packages: Option<Vec<String>>,


    /// Filter (Raw) CDRs by String (case-insensitive)
    #[arg(short, long = "string-search", num_args=1.., value_delimiter=',')]
    string: Option<Vec<String>>,

    /// Filter (Raw) CDRs by RegEx (case-sensitive)
    #[arg(short, long = "regex-search")]
    regex: Option<String>,


    /// Prints the CDR in a prettier and reduced manner
    /// 
    /// Only prints the more important packages/values and displays them in a more readable way (One package per Line)
    /// Additional Calling/Called Numbers are omitted if the values are the same. A few important values are converted for better 
    /// readability. For "packets_lost" a percentage is calculated and displayed (see packets_lost for calculation explanation).
    #[arg(short = 'R', long = "reduced", verbatim_doc_comment)]
    print_reduced: bool,

    /// Prints the CDRs "Raw" like they were provided in the input
    #[arg(long = "raw")]
    print_raw: bool,

    /// Prints the CDRs in CSV format
    #[arg(long = "csv")]
    print_csv: bool,

}

#[derive(Debug, Clone)]
struct CDR {
    flag: String,
    length: String,
    packages: Vec<Package>,
    filter_out: bool,
    error: Option<String>,
}

#[derive(Debug, Clone)]
enum Package {
    BasicPackage(BasicPackage),
    CallIdPackage(CallIdPackage), 
    RtpPackage(RtpPackage),
    CodecsPackage(CodecsPackage), 
    ForkingPackage(ForkingPackage),
    String(String)
}

#[derive(Debug, Clone)]
struct BasicPackage {
    identifier: String,
    length: String,
    account: String, // customer ID, otherwise 0
    incoming: bool, // direction of the call
    date: NaiveDate, // Call start date
    time: NaiveTime, // Call start time
    duration_conn: u16, // Time between call connect and call release, 0 if unanswered
    duration_conn_ring: u16, // Time between call alert and call release, 0 if cancelled or failed before ringing
    duration_total: u16, // Time between call setup and call release including liberation of circuits
    cdr_generator_ip: Ipv4Addr, // IP address of the switch generating the CDR
    access_code: String, // Set by the applications when an access code is needed to authorize customer to call
    presentation: String, // Basically CLIR (to hide caller number)
    calling_number_numbering_plan: String, // Numbering plan of the calling party number (0=Unknown, 1=ISDN, 3=DATA, 4=TELEX)
    calling_number_category: String, // Calling party category (see Section 3.10.2. in Cirpack CDR handling Manual)
    calling_number_nature: String, // Nature of calling number (see Section 3.10.3. in Cirpack CDR handling Manual)
    calling_number: String, // Number of the caller
    calling_number_additional_nature: String, // Nature of the additional calling party address (see Section 3.10.3. in Cirpack CDR handling Manual)
    calling_number_additional: String, // Calling number provided by the user ("X" if empty or it contained illegal characters)
    called_number_access_type: String, // Access type of called number (0|2=Analog 1|4=ISDN) (see Section 3.10.1. in Cirpack CDR handling Manual)
    called_number_numbering_plan: String, // Numbering plan of the called party (0=Unknown, 1=ISDN, 3=DATA, 4=TELEX)
    called_number_nature: String, // Nature of called number (see Section 3.10.3. in Cirpack CDR handling Manual)
    called_number: String, // Number of the callee
    real_called_number_category: String, // Final destination Category (0=no indication, 1=ordinary subscriber, 2=payphone)
    real_called_number_type: String, // Final destination Type (0=terminating access non-IDSN, 1=terminating access ISDN)
    real_called_number_nature: String, // Final destination Nature (see Section 3.10.3. in Cirpack CDR handling Manual)
    real_called_number: String, // Final destination number (rewritten by the network)
    billing: String, // Defined by config in ts.cfg (0=Generate, 1=Sale)
    service_code: String, // Identifies invoked Service
    release_location: String, // Indicates the location where the call has been released (B=Called, F=Calling, L=Local)
    release_cause: String, // Call release cause
    operator_id: String, // Call routing operator code (ts.cfg)
    operator_circuits: String, // Circuit Identifier 
    trunk_incoming: String, // Incoming trunk group name defined in the config
    trunk_outgoing: String, // Outgoing trunk group name defined in the config
    unit: String, // Number of charge units received or sent in charging message during the call.
}

#[derive(Debug, Clone)]
struct CallIdPackage {
    identifier: String,
    length: String,
    call_id: String,
}

#[derive(Debug, Clone)]
struct RtpPackage {
    identifier: String,
    length: String,
    duration: u32,
    bytes_sent: u32,
    bytes_received : u32,
    packets_sent : u32,
    packets_received : u32,
    packets_lost : u32,
    avg_jitter : u32,
    avg_delay : u32,
    additional : Vec<String>,
    packets_lost_percent : f32 // Custom
}

#[derive(Debug, Clone)]
enum Codecs {
    G711u,
    Gsm,
    G723,
    G711a,
    G722,
    G729,
    G726_16,
    G726_32,
    G726Wb,
    Aal2G726_16,
    Aal2G726_24,
    Aal2G726_32,
    Aal2G726_40,
    Amr,
    AmrWb,
    Clearmode,
    Ilbc,
    Speex,
    T38,
    Other(String)
}

#[derive(Debug, Clone)]
struct CodecsPackage {
    identifier: String,
    length: String,
    codec: Codecs,
    ptime: u8, 
    silence_suppression: String,
    echo_canceller: String,
    event: String,
    additional: Vec<String>,
}

#[derive(Debug, Clone)]
struct ForkingPackage {
    identifier: String,
    length: String,
    contact: String,
    user_agent: String, 
}

#[derive(Debug)]
enum ConstraintError {
    InvalidFormat,
    ParseError,
}




impl CDR {
    pub fn new() -> Self {
        CDR { 
            flag: String::new(),
            length: String::new(),
            packages: Vec::new(),
            filter_out: false,
            error: None,
        }
    }

    pub fn reset(&mut self) {
        self.flag = String::new();
        self.length = String::new();
        self.packages = Vec::new();
        self.filter_out = false;
        self.error = None;
    }

    fn color_print(&self) -> String {

        return format!("{}${} {}", 
        {
            match self.flag.as_str() {
                "IB" => "IB".truecolor(255, 35, 108), // Custom Color: #ff236c
                "PC" => "PC".truecolor(255, 108, 35), // Custom Color: #ff6c23
                _ => self.flag.normal()
            }
        }, 
        &self.length, 
        {
            let mut packages: String = String::new();

            for pack in &self.packages {
                packages.push_str(&pack.color_print());
                packages.push_str(" ");
            }

            packages
        }
    );
    }

    fn color_print_reduced(&self) -> String {

        return format!("{}{}{}{} {}", 
        "╭─".truecolor(92, 92, 92),
        "(".truecolor(92, 92, 92),
        {
            match self.flag.as_str() {
                "IB" => "IB".truecolor(255, 35, 108), // Custom Color: #ff236c
                "PC" => "PC".truecolor(255, 108, 35), // Custom Color: #ff6c23
                "TR" => "TR".truecolor(31, 173, 126), // Custom Color: #1fad7e
                "GO" => "GO".truecolor(255, 35, 108), // Custom Color: #ff236c
                "GI" => "GI".truecolor(255, 108, 35), // Custom Color: #ff6c23
                _ => self.flag.normal()
            }
        }, 
        ")".truecolor(92, 92, 92),
        {
            let mut packages: String = String::new();
            let mut printedpkgcount = 0;
            let relevantpkgcount = self.packages.iter().filter(|p| ["T", "Z", "O", "V", "f"].contains(&p.get_identifier().as_str())).count();

            for pack in self.packages.iter() {

                if ["T", "Z", "O", "V", "f"].contains(&pack.get_identifier().as_str()){

                    if printedpkgcount+1 == relevantpkgcount {
                        packages.push_str(&"╰ ".truecolor(92, 92, 92).to_string())
                    }else if printedpkgcount != 0{
                        packages.push_str(&"├ ".truecolor(92, 92, 92).to_string())
                    }
                    
                    packages.push_str(&pack.color_print_reduced());
                    printedpkgcount += 1;
                }
            }
            packages
        }
    );
    }

    fn color_print_csv(&self) -> String {

        let bp: Option<&BasicPackage> = self.packages
        .iter()
        .filter_map(|p| {
            if let Package::BasicPackage(bp) = p {
                Some(bp)
            } else {
                None
            }
        })
        .next();

        if bp.is_none() {
            return "".to_string();
        }

        return format!("\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"", 
            self.flag,
            &bp.unwrap().incoming,
            &bp.unwrap().date,
            &bp.unwrap().time,
            &bp.unwrap().duration_total,
            &bp.unwrap().presentation,
            if bp.unwrap().calling_number.contains("@") { numberonly(&bp.unwrap().calling_number) }else{ bp.unwrap().calling_number.to_string() },
            if bp.unwrap().calling_number_additional.contains("@") { numberonly(&bp.unwrap().calling_number_additional) }else{ bp.unwrap().calling_number_additional.to_string() },
            if bp.unwrap().called_number.contains("@") { numberonly(&bp.unwrap().called_number) }else{ bp.unwrap().called_number.to_string() },
            if bp.unwrap().real_called_number.contains("@") { numberonly(&bp.unwrap().real_called_number) }else{ bp.unwrap().real_called_number.to_string() },
            &bp.unwrap().release_location,
            &bp.unwrap().release_cause,
        );

    }
}



impl fmt::Display for Codecs {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Codecs::G711u => write!(f, "G.711u"),
            Codecs::Gsm => write!(f, "GSM"),
            Codecs::G723 => write!(f, "G.723"),
            Codecs::G711a => write!(f, "G.711a"),
            Codecs::G722 => write!(f, "G.722"),
            Codecs::G729 => write!(f, "G.729"),
            Codecs::G726_16 => write!(f, "G.726-16"),
            Codecs::G726_32 => write!(f, "G.726-32"),
            Codecs::G726Wb => write!(f, "G.726-WB"),
            Codecs::Aal2G726_16 => write!(f, "AAL2-G726-16"),
            Codecs::Aal2G726_24 => write!(f, "AAL2-G726-24"),
            Codecs::Aal2G726_32 => write!(f, "AAL2-G726-32"),
            Codecs::Aal2G726_40 => write!(f, "AAL2-G726-40"),
            Codecs::Amr => write!(f, "AMR"),
            Codecs::AmrWb => write!(f, "AMR-WB"),
            Codecs::Clearmode => write!(f, "Clearmode"),
            Codecs::Ilbc => write!(f, "iLBC"),
            Codecs::Speex => write!(f, "Speex"),
            Codecs::T38 => write!(f, "T.38"),
            Codecs::Other(string) => write!(f, "{}", string),
        }
    }
}



impl Package {
    fn color_print(&self) -> String {

        match self {
            Package::BasicPackage(basic_package) => format!("{}",  basic_package.color_print()),
            Package::CallIdPackage(call_id_package) => format!("{}", call_id_package.color_print()),
            Package::RtpPackage(rtp_package) => format!("{}", rtp_package.color_print()),
            Package::CodecsPackage(codecs_package) => format!("{}", codecs_package.color_print()),
            Package::ForkingPackage(forking_package) => format!("{}", forking_package.color_print()),
            Package::String(string) => format!("{}", string),
        }
    }

    fn color_print_reduced(&self) -> String {

        match self {
            Package::BasicPackage(basic_package) => format!("{}\n",  basic_package.color_print_reduced()),
            Package::CallIdPackage(call_id_package) => format!("{}\n", call_id_package.color_print()),
            Package::RtpPackage(rtp_package) => format!("{}\n", rtp_package.color_print_reduced()),
            Package::CodecsPackage(codecs_package) => format!("{}\n", codecs_package.color_print()),
            Package::ForkingPackage(forking_package) => format!("{}\n", forking_package.color_print()),
            Package::String(_) => "".to_string(),
        }
    }

    fn get_identifier(&self) -> String {

        return match &self {
            Package::BasicPackage(basic_package) => format!("{}",  basic_package.get_identifier()),
            Package::CallIdPackage(call_id_package) => format!("{}", call_id_package.get_identifier()),
            Package::RtpPackage(rtp_package) => format!("{}", rtp_package.get_identifier()),
            Package::CodecsPackage(codecs_package) => format!("{}", codecs_package.get_identifier()),
            Package::ForkingPackage(forking_package) => format!("{}", forking_package.get_identifier()),
            Package::String(_) => "_".to_string(),
        };
    }
}



impl BasicPackage {
    pub fn new() -> Self {
        BasicPackage {
            identifier: "T".to_string(),
            length: "_".to_string(),
            account: "_".to_string(),
            incoming: true,
            date: NaiveDate::from_ymd_opt(1970, 1, 1).unwrap(),
            time: NaiveTime::from_hms_milli_opt(0, 0, 0, 0).unwrap(),
            duration_conn: 0,
            duration_conn_ring: 0,
            duration_total: 0,
            cdr_generator_ip: Ipv4Addr::new(0, 0, 0, 0),
            access_code: "_".to_string(),
            presentation: "_".to_string(),
            calling_number_numbering_plan: "_".to_string(),
            calling_number_category: "_".to_string(),
            calling_number_nature: "_".to_string(),
            calling_number: "_".to_string(),
            calling_number_additional_nature: "_".to_string(),
            calling_number_additional: "_".to_string(),
            called_number_access_type: "_".to_string(),
            called_number_numbering_plan: "_".to_string(),
            called_number_nature: "_".to_string(),
            called_number: "_".to_string(),
            real_called_number_category: "_".to_string(),
            real_called_number_type: "_".to_string(),
            real_called_number_nature: "_".to_string(),
            real_called_number: "_".to_string(),
            billing: "_".to_string(),
            service_code: "_".to_string(),
            release_location: "_".to_string(),
            release_cause: "_".to_string(),
            operator_id: "_".to_string(),
            operator_circuits: "_".to_string(),
            trunk_incoming: "_".to_string(),
            trunk_outgoing: "_".to_string(),
            unit: "_".to_string(),
        }
    }

    fn color_print(&self) -> String {

        return format!("{}{} {} {} {} {} {}s {}s {}s {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}", 
        &self.identifier,
        &self.length,
        &self.account,
        (if self.incoming {"I"} else {"O"}).truecolor(244, 67, 54),
        &self.date.format("%Y%m%d").to_string().truecolor(69, 142, 237),
        &self.time.format("%H%M%S").to_string().truecolor(69, 142, 237),
        &self.duration_conn,
        &self.duration_conn_ring,
        &self.duration_total.to_string().truecolor(113, 193, 116),
        &self.cdr_generator_ip,
        &self.access_code,
        (if self.presentation == "1" {"ANON".to_string().truecolor(244, 67, 54)} else {self.presentation.normal()}),
        &self.calling_number_numbering_plan,
        &self.calling_number_category,
        &self.calling_number_nature,
        color_number(&self.calling_number, 255, 152, 0, false),
        &self.calling_number_additional_nature.to_string().truecolor(184, 184, 184),
        color_number(&self.calling_number_additional, 224, 135, 0, true),
        &self.called_number_access_type,
        &self.called_number_numbering_plan,
        &self.called_number_nature,
        color_number(&self.called_number, 255, 152, 0, false),
        &self.real_called_number_category.to_string().truecolor(184, 184, 184),
        &self.real_called_number_type.to_string().truecolor(184, 184, 184),
        &self.real_called_number_nature.to_string().truecolor(184, 184, 184),
        color_number(&self.real_called_number, 224, 135, 0, true),
        &self.billing,
        &self.service_code,
        format!("{}:{}", &self.release_location, if self.release_cause == "16" {"ok".to_string()} else {self.release_cause.to_string()}).truecolor(26, 115, 232),
        &self.operator_id,
        &self.operator_circuits,
        &self.trunk_incoming.to_string().truecolor(230, 198, 81), // Custom color #e6c651
        "->".truecolor(175, 175, 175),
        &self.trunk_outgoing.to_string().truecolor(255, 146, 95), // Custom color #ff925f
        &self.unit)

    }

    fn color_print_reduced(&self) -> String {

        return format!("{} {} {} {} {}s{} {} {} {} {} {} {} {} {} {} {}", 
        &self.date.format("%Y-%m-%d").to_string().truecolor(69, 142, 237),
        &self.time.format("%H:%M:%S").to_string().truecolor(69, 142, 237),
        "│".truecolor(92, 92, 92),
        (if self.incoming {"I"} else {"O"}).truecolor(244, 67, 54),
        &self.duration_total.to_string().truecolor(113, 193, 116),
        (if self.presentation == "1" {format!(" {}", "ANON".truecolor(244, 67, 54).underline())} else {"".to_string()}),
        "│".truecolor(92, 92, 92),
        format!("{}{}", 
            color_number(&self.calling_number, 255, 152, 0, false), 
            (
                if &self.calling_number_additional != "X" && &self.calling_number != &self.calling_number_additional {
                    format!(" {}{}{}", "(".truecolor(184, 184, 184), color_number(&self.calling_number_additional, 224, 135, 0, true), ")".truecolor(184, 184, 184))
                }else{
                    "".to_string()
                }
            )
        ),
        "->",
        format!("{}{}", 
            color_number(&self.called_number, 255, 152, 0, false), 
            (
                if &self.real_called_number != "X" {
                    format!(" {}{}{}", "(".truecolor(184, 184, 184), color_number(&self.real_called_number, 224, 135, 0, true), ")".truecolor(184, 184, 184))
                } else {
                    "".to_string()
                }
            )
        ),
        "│".truecolor(92, 92, 92),
        format!("{}:{}", &self.release_location, if self.release_cause == "16" {"ok".to_string()} else {self.release_cause.to_string()}).truecolor(26, 115, 232),
        "│".truecolor(92, 92, 92),
        // &self.trunk_incoming.to_string().truecolor(133, 173, 134), // Custom color #85ad86
        &self.trunk_incoming.to_string().truecolor(230, 198, 81), // Custom color #e6c651
        "->".truecolor(184, 184, 184),
        // &self.trunk_outgoing.to_string().truecolor(210, 142, 137), // Custom color #d28e89
        &self.trunk_outgoing.to_string().truecolor(255, 146, 95), // Custom color #ff925f
        )

    }

    fn get_identifier(&self) -> &String {
        return &self.identifier;
    }
}



impl CallIdPackage {
    pub fn new(len: String, string: String) -> Self {
        CallIdPackage {
            identifier: "Z".to_string(),
            length: len,
            call_id: string,
        }
    }

    fn color_print(&self) -> String {

        if let Some(atidx) = self.call_id.find("@") {
            return format!("{}{} {}{} ", 
            &self.identifier.truecolor(255, 0, 255),
            &self.length.truecolor(255, 0, 255), 
            &self.call_id[..atidx].truecolor(177, 44, 201),
            &self.call_id[atidx..])
        } 

        return format!("{}{} {}", 
        &self.identifier.truecolor(255, 0, 255),
        &self.length.truecolor(255, 0, 255), 
        &self.call_id.truecolor(177, 44, 201))

    }

    fn get_identifier(&self) -> &String {
        return &self.identifier;
    }
}



impl RtpPackage {
    pub fn new() -> Self {
        RtpPackage {
            identifier: "O".to_string(),
            length: "_".to_string(),
            duration: 0,
            bytes_sent: 0,
            bytes_received : 0,
            packets_sent : 0,
            packets_received : 0,
            packets_lost : 0,
            avg_jitter : 0,
            avg_delay : 0,
            additional : Vec::new(),
            packets_lost_percent : 0.0
        }
    }

    fn color_print(&self) -> String {

        return format!("{}{} {}ms {}bS {}bR {}pS {}pR {}pL {}aJ {}aD {}", 
        &self.identifier,
        &self.length,
        &self.duration.to_string().truecolor(75, 174, 78), // Custom Color: #4bae4e
        &self.bytes_sent.to_string().truecolor(68, 175, 139), // Custom Color: #44af8b
        &self.bytes_received.to_string().truecolor(68, 175, 139), // Custom Color: #44af8b
        &self.packets_sent.to_string().truecolor(75, 174, 78), // Custom Color: #4bae4e
        &self.packets_received.to_string().truecolor(75, 174, 78), // Custom Color: #4bae4e
        &self.packets_lost.to_string().truecolor(200, 134, 86), // Custom Color: #c88656
        &self.avg_jitter.to_string().truecolor(200, 181, 86), // Custom Color: #c8b556
        &self.avg_delay.to_string().truecolor(200, 181, 86), // Custom Color: #c8b556
        &self.additional.join(" ").to_string().truecolor(175, 175, 175), // Custom Color: #afafaf
        );

    }

    fn color_print_reduced(&self) -> String {

        return format!("{}{} {}ms {} ↑ {} {}  ↓ {} {} {} {}pL {} {} {}aJ {}aD {} {}", 
        &self.identifier,
        &self.length,
        &self.duration.to_string().truecolor(75, 174, 78), // Custom Color: #4bae4e
        "│".truecolor(92, 92, 92),
        bytes_to_humanreadable(self.bytes_sent).truecolor(68, 175, 139), // Custom Color: #44af8b
        format!("({}p)", &self.packets_sent.to_string()).truecolor(184, 184, 184), // Custom Color: #b8b8b8
        bytes_to_humanreadable(self.bytes_received).truecolor(68, 175, 139), // Custom Color: #44af8b
        format!("({}p)", &self.packets_received.to_string()).truecolor(184, 184, 184), // Custom Color: #b8b8b8
        "│".truecolor(92, 92, 92),
        &self.packets_lost.to_string().truecolor(200, 134, 86), // Custom Color: #c88656
        format!("({}%)", (format!("{:.2}", &self.packets_lost_percent)).to_string()).truecolor(184, 184, 184), // Custom Color: #b8b8b8
        "│".truecolor(92, 92, 92),
        &self.avg_jitter.to_string().truecolor(200, 181, 86), // Custom Color: #c8b556
        &self.avg_delay.to_string().truecolor(200, 181, 86), // Custom Color: #c8b556
        "│".truecolor(92, 92, 92),
        &self.additional.join(" ").to_string().truecolor(175, 175, 175), // Custom Color: #afafaf
        );

    }

    fn get_identifier(&self) -> &String {
        return &self.identifier;
    }
}



impl CodecsPackage {
    pub fn new() -> Self {
        CodecsPackage {
            identifier: "V".to_string(),
            length: "_".to_string(),
            codec: Codecs::Other("".to_string()),
            ptime: 0, 
            silence_suppression: "_".to_string(),
            echo_canceller: "_".to_string(),
            event: "_".to_string(),
            additional: Vec::new(),
        }
    }

    fn color_print(&self) -> String {

        let additional = match self.additional.split_last() {
            None => String::new(),
            Some((last, [])) => last.truecolor(0, 220, 245).to_string(),
            Some((last, rest)) => format!("{} {}", rest.join(" "), last.truecolor(0, 220, 245)),
        };

        return format!("{}{} {} {}pt {} {} {} {}",
        &self.identifier,
        &self.length,
        &self.codec.to_string().truecolor(0, 220, 245),
        &self.ptime.to_string().truecolor(0, 220, 245),
        &self.silence_suppression,
        &self.echo_canceller,
        &self.event,
        additional);

    }

    fn get_identifier(&self) -> &String {
        return &self.identifier;
    }
}



impl ForkingPackage {
    pub fn new() -> Self {
        ForkingPackage {
            identifier: "f".to_string(),
            length: "_".to_string(),
            contact: "_".to_string(),
            user_agent: "_".to_string()
        }
    }

    fn color_print(&self) -> String {
        // return "ForkingPackage".to_string()
        return format!("{}{} {} {}", 
        &self.identifier,
        &self.length,
        &self.contact, 
        &self.user_agent);
    }

    fn get_identifier(&self) -> &String {
        return &self.identifier;
    }
}




fn bytes_to_humanreadable(bytes: u32) -> String {
    let bytes = bytes as f64;
    if bytes < 1024.0 {
    return format_bytes(bytes, "B");
    } else if bytes < 1024.0 * 1024.0 {
    return format_bytes(bytes / 1024.0, "KB");
    } else if bytes < 1024.0 * 1024.0 * 1024.0 {
    return format_bytes(bytes / (1024.0 * 1024.0), "MB");
    } else {
    return format_bytes(bytes / (1024.0 * 1024.0 * 1024.0), "GB");
    }
}



fn format_bytes(value: f64, unit: &str) -> String {
    if value.fract() == 0.0 {
    format!("{:.0} {}", value, unit)
    } else {
    format!("{:.2} {}", value, unit)
    }
}



fn check_constraint(constraint: &str, value: u32, constraint_multiplier: u32) -> Result<bool, ConstraintError> {
    // Remove any whitespace
    let constraint = constraint .trim();  
    
    // Check for full range (e.g., "8-15")
    if constraint.contains('-') {
        let parts: Vec<&str> = constraint.split('-').collect();
        if parts.len() != 2 {
            return Err(ConstraintError::InvalidFormat);
        }
        
        let lower = constraint_multiplier * parts[0].parse::<u32>().map_err(|_| ConstraintError::ParseError)?;
        let upper = constraint_multiplier * parts[1].parse::<u32>().map_err(|_| ConstraintError::ParseError)?;
        
        return Ok(value >= lower && value <= upper);
    }
    
    // Check for less than or equal (e.g., "<=30")
    if constraint.starts_with('≤') || constraint.starts_with("<=") {
        let upper = constraint_multiplier * constraint.trim_start_matches("<=").trim_start_matches("≤")
            .parse::<u32>().map_err(|_| ConstraintError::ParseError)?;
        return Ok(value <= upper);
    }

    // Check for less than (e.g., "<30")
    if constraint.starts_with('<') {
        let upper = constraint_multiplier * constraint[1..].parse::<u32>().map_err(|_| ConstraintError::ParseError)?;
        return Ok(value < upper);
    }
    
    // Check for greater than or equal (e.g., ">=30")
    if constraint.starts_with('≥') || constraint.starts_with(">=") {
        let lower = constraint_multiplier * constraint.trim_start_matches(">=").trim_start_matches("≥")
            .parse::<u32>().map_err(|_| ConstraintError::ParseError)?;
        return Ok(value >= lower);
    }

    // Check for greater than (e.g., ">30")
    if constraint.starts_with('>') {
        let lower = constraint_multiplier * constraint[1..].parse::<u32>().map_err(|_| ConstraintError::ParseError)?;
        return Ok(value > lower);
    }
    
    // If no special constraint, try parsing as an exact number
    if let Ok(exact) = constraint.parse::<u32>() {
        return Ok(value == constraint_multiplier * exact);
    }
    
    Err(ConstraintError::InvalidFormat)
}



fn rellocmachtes(cdr_relloc: &String, compare_relloc: &str) -> bool {

    if (cdr_relloc == "CD" && compare_relloc == "B") || 
        (cdr_relloc == "CG" && compare_relloc == "F") {
        return true
    }

    return &cdr_relloc == &compare_relloc

}



fn numberonly(string: &String) -> String{
    // Try to narrow down the string to the actual number, not the whole URI
    let mut endidx = string.find("@").unwrap_or( string.find(">").unwrap_or(string.len()));
    if endidx > string.find(";").unwrap_or(string.len()) {
        endidx = string.find(";").unwrap_or(string.len())
    }
    // Check if number contains C60 and is inside number
    if let Some(c60idx) = string.to_lowercase().find("c60").filter(|x| x < &endidx) {
        // The lighter yellow color used for the C60 is not following the Table, i used: #ffc670 / 255, 198, 112
        return format!("{}{}", string[0..c60idx].to_string(), string[c60idx+9..endidx].to_string());
    }else{
        return format!("{}", string[0..endidx].to_string());
    }
}



fn numbermachtes(cdr_number: &String, compare_number: &str) -> bool {

    let mut cdr: String = cdr_number.to_string(); // Number as its found in the CDR
    let mut comp: String = compare_number.to_string(); // Argument of given Flag

    // Removes host part
    if let Some(atidx) = cdr.find("@") {
        cdr = cdr[..atidx].to_string()
    }
    if let Some(atidx) = comp.find("@") {
        comp = comp[..atidx].to_string()
    }

    // Removes C60 in CDR-Number if you don't search for one
    if let Some(c60idx) = cdr.to_lowercase().find("c60") {
        if !comp.to_lowercase().contains("c60") {   
            cdr = format!("{}{}", &cdr[..c60idx], &cdr[c60idx+9..]);
        }
    }

    // Finally compare numbers
    return cdr.to_lowercase().contains(&comp.to_lowercase());

}



fn color_number(string: &String, rval: u8, gval: u8, bval: u8, greyrest: bool) -> String{
    // Try to narrow down the string to the actual number, not the whole URI
    let mut endidx = string.find("@").unwrap_or( string.find(">").unwrap_or(string.len()));
    if endidx > string.find(";").unwrap_or(string.len()) {
        endidx = string.find(";").unwrap_or(string.len())
    }
    // Check if number contains C60 and is inside number
    if let Some(c60idx) = string.to_lowercase().find("c60").filter(|x| x < &endidx) {
        // The lighter yellow color used for the C60 is not following the Table, i used: #ffc670 / 255, 198, 112
        return format!("{}{}{}{}", 
            string[0..c60idx].to_string().truecolor(rval, gval, bval), 
            string[c60idx..c60idx+9].to_string().truecolor(255, 198, 112), 
            string[c60idx+9..endidx].to_string().truecolor(rval, gval, bval), 
            if greyrest { string[endidx..].to_string().truecolor(184, 184, 184) }else{ string[endidx..].to_string().normal() }
        );
    }else{
        return format!("{}{}", 
            string[0..endidx].to_string().truecolor(rval, gval, bval), 
            if greyrest { string[endidx..].to_string().truecolor(184, 184, 184) }else{ string[endidx..].to_string().normal() }
        );
    }
}



// fn parse_to_net(ipv4: &String) -> Ipv4Net {
//     return match ipv4.parse() {
//         Ok(ip) => ip,
//         Err(_e) => {
//             let inputip: Ipv4Addr = match ipv4.parse() {
//                 Ok(ip) => ip,
//                 Err(_e) => {
//                     eprintln!("[Error] Unable to parse given IP '{}'", ipv4);
//                     std::process::exit(1);
//                 }
//             };
//             Ipv4Net::new(inputip, 32).unwrap() // Could this be unsafe, theoretically not?
//         }
//     };
// }



fn hex_to_ip(hex: &str) -> Ipv4Addr {

    if hex.len() == 8 {

        let aclass = u8::from_str_radix(&hex[..2], 16);
        let bclass = u8::from_str_radix(&hex[2..4], 16);
        let cclass = u8::from_str_radix(&hex[4..6], 16);
        let dclass = u8::from_str_radix(&hex[6..8], 16);

        let strip = format!("{}.{}.{}.{}", &aclass.unwrap(), &bclass.unwrap(), &cclass.unwrap(), &dclass.unwrap());

        let ip: Ipv4Addr = match strip.parse() {
            Ok(ip) => ip,
            Err(_e) => {
                _ = writeln!(io::stderr(), "[Error] Unable to parse given HEX to IP '{}'", hex);
                std::process::exit(1);
            },
        };

        return ip;

    }else {
        _ = writeln!(io::stderr(), "[Error] Unable to parse given HEX to IP '{}'", hex);
        std::process::exit(1);
    }

}



// fn ip_to_hex(ipv4: Ipv4Addr) -> String {
//     let iparr = ipv4.octets();
//     let mut iphex = "".to_string();
//     for ia in iparr {
//         if ia < 16 {
//             iphex.push_str(format!("0{:x}", ia).as_str());
//         }else{
//             iphex.push_str(format!("{:x}", ia).as_str());
//         }
//     }
//     return iphex;
// }



fn color_print_cdr(args: &Args, cdr_obj: &mut CDR, cdr_buffer: &String, printcsvheader: &mut bool) {

//     // COLOR LIST

//     // I previously tried using the default Terminal Colors, that approach is conveniant, but limited for future change.
//     // Now i switched to manually using Truecolor RGB codes. This could probably be solved easier in some other way in the future
//     // Here's the List of the Color palette:

//     // |             | WHITE         | DARK       | BLACK      | RED           | GREEN         | YELLOW       | BLUE         | MAGENTA      | CYAN        | LIGHT         |
//     // |-------------|---------------|------------|------------|---------------|---------------|--------------|--------------|--------------|-------------|---------------|
//     // | Color       | 235, 235, 235 | 18, 18, 18 | 71, 71, 71 | 244, 67, 54   | 76, 175, 80   | 255, 152, 0  | 26, 115, 232 | 177, 44, 201 | 0, 184, 204 | 235, 235, 235 |
//     // | Color Light | 255, 255, 255 | 18, 18, 18 | 92, 92, 92 | 247, 110, 100 | 113, 193, 116 | 255, 173, 51 | 69, 142, 237 | 193, 71, 215 | 0, 220, 245 | 255, 255, 255 |
//     // | Color Dark  | 214, 214, 214 | 18, 18, 18 | 51, 51, 51 | 230, 40, 33   | 68, 156, 71   | 224, 135, 0  | 20, 100, 204 | 148, 37, 167 | 0, 147, 163 | 214, 214, 214 |

//     // Here is a more readable version using Coolors:

//     // Color: https://coolors.co/ebebeb-121212-474747-f44336-4caf50-ff9800-1a73e8-b12cc9-00b8cc-ebebeb
//     // Color Light: https://coolors.co/ffffff-121212-5c5c5c-f76e64-71c174-ffad33-458eed-c147d7-00dcf5-ffffff
//     // Color Dark: https://coolors.co/d6d6d6-121212-333333-e62821-449c47-e08700-1464cc-9425a7-0093a3-d6d6d6 

//     // Additional:
//     // Grey: 184, 184, 184


    // Don't print filtered Packages
    if !cdr_obj.filter_out {

        // ### Print RAW
        if args.print_raw {
            
            // println!("{}\n", cdr_buffer);
            _ = writeln!(io::stdout(), "{}\n", cdr_buffer);

        }else{
            if cdr_obj.error.is_none()  {

                if args.print_csv {

                    if *printcsvheader {
                        _ = writeln!(io::stdout(), "\"flag\",\"incoming\",\"date\",\"time\",\"duration_total\",\"presentation\",\"called_number\",\"calling_number_additional\",\"called_number\",\"real_called_number\",\"release_locaton\",\"release_cause\"");
                        *printcsvheader = false;
                    }
                    
                    _ = writeln!(io::stdout(), "{}", &cdr_obj.color_print_csv());

                }else{
                    if !args.print_reduced {
                        
                        // ### Print Fancy
                        _ = writeln!(io::stdout(), "{}\n", &cdr_obj.color_print());
                        
                    }else{
                        
                        // ### Print Fancy Reduced ###
                        _ = writeln!(io::stdout(), "{}", cdr_obj.color_print_reduced());
                    }
                }
            }else{
                _ = writeln!(io::stderr(), "  [Error] {}\n", cdr_obj.error.as_ref().unwrap_or(&"No Errortext present".to_string()))
            }
        }
    }
}



fn filter_cdr(args: &Args, cdr_obj: &mut CDR, cdr_buffer: &String, negated_filters: &HashSet<&str>) {

    cdr_obj.filter_out = true;

    let mut filter_results: IndexMap<String, bool> = IndexMap::new();



    // ### Flag ### 
    if args.flag.is_some() {
        if args.flag.as_ref().unwrap().into_iter().any(|arg| !arg.trim().is_empty() && arg.trim() == cdr_obj.flag){
            filter_results.insert("flag".to_string(), true);
        }else{
            filter_results.insert("flag".to_string(), false);
        }
    } 



    // ##### Filter CDR if any of the Basic Package flags are given #####
    if args.incoming || args.outgoing || args.date.is_some() || args.time.is_some() || args.duration.is_some() || args.anonymous || args.number.is_some() || args.from.is_some() || args.to.is_some() || args.addfrom.is_some() || 
       args.addto.is_some() || args.release_location.is_some() || args.release_cause.is_some() || args.trunk.is_some() || args.trunk_in.is_some() || args.trunk_out.is_some() {
    
        // Collects all Basic Packages in the CDR
        let basic_packages: Vec<&BasicPackage> = cdr_obj.packages
        .iter()
        .filter_map(|p| {
            if let Package::BasicPackage(bp) = p {
                Some(bp)
            } else {
                None
            }
        })
        .collect();


        // ### INCOMING ###
        if args.incoming {
            if basic_packages.iter().any(|bp| bp.incoming){
                filter_results.insert("incoming".to_string(), true);
            }else{
                filter_results.insert("incoming".to_string(), false);
            }
        }


        // ### OUTGOING ###
        if args.outgoing {
            if basic_packages.iter().any(|bp| !bp.incoming){
                filter_results.insert("outgoing".to_string(), true);
            }else{
                filter_results.insert("outgoing".to_string(), false);
            }
        }


        // ### DATE ### 
        if args.date.is_some() {

            let datevec = args.date.as_ref().unwrap();

            let errstr_nl = "\n        ".to_string();
            let errstr_format = "A Date has to be formatted in one of the following Ways: '26', '26/04' or '26/04/2025'. \n        (Zero-padded pairs of two digits (4 digits for the year) separated by slashes)".to_string();

            let mut fromdate: Option<NaiveDate> = None;
            let mut todate: Option<NaiveDate> = None;

            if datevec.len() == 1 || datevec.len() == 2 {

                // Parse the two date strings
                for (dateidx, datestr) in datevec.into_iter().enumerate() {

                    if datestr.trim().len() != 0 {

                        let mut adjusted_datestr = datestr.to_string();

                        if !datestr.contains("/") {
                            adjusted_datestr = format!("{}{}", datestr, Utc::now().format("/%m/%Y"));
                        }

                        let split: Split<&str> = adjusted_datestr.split("/");
                        let splitlen: usize = split.clone().count();

                        if splitlen < 1 || splitlen > 3 {
                            _ = writeln!(io::stderr(), "[Error] {}", errstr_format);
                            std::process::exit(1);
                        }
                        
                        // Use current Date if 
                        let mut day: u32 = Utc::now().day();
                        let mut month: u32 = Utc::now().month();
                        let mut year: i32 = Utc::now().year();

                        // Evaluate every day, month an year 
                        for (idx, sp) in split.enumerate() {

                            if sp.len() != 1 && sp.len() != 2 && sp.len() != 4 {
                                _ = writeln!(io::stderr(), "[Error] {}", errstr_format);
                                std::process::exit(1);
                            }

                            match idx {
                                0 => {
                                    day = sp.parse().unwrap_or_else( |_| { 
                                        _ = writeln!(io::stderr(), "[Error] Invalid Day '{}'. Has to be a Number.{}{}", sp, errstr_nl, errstr_format);
                                        std::process::exit(1);
                                    })
                                },
                                1 => {
                                    month = sp.parse().unwrap_or_else( |_| { 
                                        _ = writeln!(io::stderr(), "[Error] Invalid Month '{}'. Has to be a Number.{}{}", sp, errstr_nl, errstr_format);
                                        std::process::exit(1);
                                    })
                                }, 
                                2 => {
                                    year = sp.parse().unwrap_or_else( |_| { 
                                        _ = writeln!(io::stderr(), "[Error] Invalid Year '{}'. Has to be a Number.{}{}", sp, errstr_nl, errstr_format);
                                        std::process::exit(1);
                                    })
                                }
                                _ => {}
                            }
                        }

                        if dateidx == 0 {
                            fromdate = NaiveDate::from_ymd_opt(year, month, day);
                                
                            if fromdate.is_none() {
                                _ = writeln!(io::stderr(), "[Error] Invalid Date '{}/{}/{}'.{}{}", day, month, year, errstr_nl, errstr_format);
                                std::process::exit(1);
                            }

                        }else if dateidx == 1 {
                            todate = NaiveDate::from_ymd_opt(year, month, day);
                                
                            if todate.is_none() {
                                _ = writeln!(io::stderr(), "[Error] Invalid To-Date '{}/{}/{}'.{}{}", day, month, year, errstr_nl, errstr_format);
                                std::process::exit(1);
                            }
                        }
                    }
                }

            }else{
                _ = writeln!(io::stderr(), "[Error] To pass a Date Filter one value or two, separated by an underscore (_), are needed. Like '-d 30' or '-d 26/04_30/04' or '-d _30/04'. \n        Not providing a value on one side filters from/to the beginning/end to/from the given date.{}{}", errstr_nl, errstr_format);
                std::process::exit(1);
            }


            if datevec.len() == 1 && fromdate.is_some() {

                if basic_packages.iter().any(|bp| {
                    bp.date == fromdate.unwrap()
                }){
                    filter_results.insert("date".to_string(), true);
                }else{
                    filter_results.insert("date".to_string(), false);
                }

            } else if fromdate.is_some() && todate.is_some() {

                if basic_packages.iter().any(|bp| {
                    bp.date >= fromdate.unwrap() && bp.date <= todate.unwrap()
                }){
                    filter_results.insert("date".to_string(), true);
                }else{
                    filter_results.insert("date".to_string(), false);
                }
                
            } else if fromdate.is_some() && todate.is_none() {
                
                if basic_packages.iter().any(|bp| {
                    bp.date >= fromdate.unwrap()
                }){
                    filter_results.insert("date".to_string(), true);
                }else {
                    filter_results.insert("date".to_string(), false);
                }
                
            } else if fromdate.is_none() && todate.is_some() {
                
                if basic_packages.iter().any(|bp| {
                    bp.date <= todate.unwrap()
                }){
                    filter_results.insert("date".to_string(), true);
                }else{
                    filter_results.insert("date".to_string(), false);
                }

            } else {
                _ = writeln!(io::stderr(), "[Error] To pass a Date Filter two values are needed, separated by an underscore (_). Like '-d 26/04_30/04' or '-d _30/04'. \n        Not providing a value on one side filters from/to the beginning/end to/from the given date.{}{}", errstr_nl, errstr_format);
            
            }

        }


        // ### TIME ### 
        if args.time.is_some() {

            let timevec = args.time.as_ref().unwrap();

            let errstr_nl = "\n        ".to_string();
            let errstr_format = "A Time has to be formatted in one of the following Ways: '13', '13:07' or '13:07:21'. \n        (Zero-padded pairs of two digits separated by colons)".to_string();

            let mut fromtime: Option<NaiveTime> = None;
            let mut totime: Option<NaiveTime> = None;

            if timevec.len() == 2 {

                // Parse the two time strings
                for (timeidx, timestr) in timevec.into_iter().enumerate() {

                    if timestr.trim().len() != 0 {
                        
                        let split: Split<&str> = timestr.split(":");
                        let splitlen: usize = split.clone().count();

                        if splitlen < 1 || splitlen > 3 {
                            _ = writeln!(io::stderr(), "[Error] {}", errstr_format);
                            std::process::exit(1);
                        }

                        let mut hour: u32 = 0;
                        let mut minute: u32 = 0;
                        let mut second: u32 = 0;

                        // Evaluate every hour, minute an second 
                        for (idx, sp) in split.enumerate() {

                            if sp.len() != 1 && sp.len() != 2 {
                                _ = writeln!(io::stderr(), "[Error] {}", errstr_format);
                                std::process::exit(1);
                            }

                            match idx {
                                0 => {
                                    hour = sp.parse().unwrap_or_else( |_| { 
                                        _ = writeln!(io::stderr(), "[Error] Invalid Hour '{}'. Has to be a Number.{}{}", sp, errstr_nl, errstr_format);
                                        std::process::exit(1);
                                    })
                                },
                                1 => {
                                    minute = sp.parse().unwrap_or_else( |_| { 
                                        _ = writeln!(io::stderr(), "[Error] Invalid Minute '{}'. Has to be a Number.{}{}", sp, errstr_nl, errstr_format);
                                        std::process::exit(1);
                                    })
                                }, 
                                2 => {
                                    second = sp.parse().unwrap_or_else( |_| { 
                                        _ = writeln!(io::stderr(), "[Error] Invalid Year '{}'. Has to be a Number.{}{}", sp, errstr_nl, errstr_format);
                                        std::process::exit(1);
                                    })
                                }
                                _ => {}
                            }
                        }

                        if timeidx == 0 {
                            fromtime = NaiveTime::from_hms_opt(hour, minute, second);
                                
                            if fromtime.is_none() {
                                _ = writeln!(io::stderr(), "[Error] Invalid Time '{}'.{}{}", timevec.join("_"), errstr_nl, errstr_format);
                                std::process::exit(1);
                            }

                        }else if timeidx == 1 {
                            totime = NaiveTime::from_hms_opt(hour, minute, second);
                                
                            if totime.is_none() {
                                _ = writeln!(io::stderr(), "[Error] Invalid To-Time '{}'.{}{}", timevec.join("_"), errstr_nl, errstr_format);
                                std::process::exit(1);
                            }
                        }
                    }
                }

            }else{
                _ = writeln!(io::stderr(), "[Error] To pass a Time Filter two values are needed, separated by an underscore (_). Like '-t 12:48_13:25' or '-t _15:37'. \n        Not providing a value on one side filters from/to the beginning/end of the file to/from the given time.{}{}", errstr_nl, errstr_format);
                std::process::exit(1);
            }


            if fromtime.is_some() && totime.is_some() {

                if basic_packages.iter().any(|bp| {
                    bp.time >= fromtime.unwrap() && bp.time <= totime.unwrap()
                }){
                    filter_results.insert("time".to_string(), true);
                }else{
                    filter_results.insert("time".to_string(), false);
                }
                
            } else if fromtime.is_some() && totime.is_none() {
                
                if basic_packages.iter().any(|bp| {
                    bp.time >= fromtime.unwrap()
                }){
                    filter_results.insert("time".to_string(), true);
                }else {
                    filter_results.insert("time".to_string(), false);
                }
                
            } else if fromtime.is_none() && totime.is_some() {
                
                if basic_packages.iter().any(|bp| {
                    bp.time <= totime.unwrap()
                }){
                    filter_results.insert("time".to_string(), true);
                }else{
                    filter_results.insert("time".to_string(), false);
                }

            } else {
                _ = writeln!(io::stderr(), "[Error] To pass a Time Filter two values are needed, separated by an underscore (_). Like '-t 12:48_13:25' or '-t _15:37'. \n        Not providing a value on one side filters from/to the beginning/end of the file to/from the given time.{}{}", errstr_nl, errstr_format);
            
            }
        }


        // ### DURATION ### 
        if args.duration.is_some() {
            if basic_packages.iter().any(|bp| {
                args.duration.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, bp.duration_total.into(), 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The duration constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("duration".to_string(), true);
            }else{
                filter_results.insert("duration".to_string(), false);
            }
        } 


        // ### ANONYMOUS ### 
        if args.anonymous {
            if basic_packages.iter().any(|bp| bp.presentation.to_lowercase().starts_with("1")){
                filter_results.insert("anonymous".to_string(), true);
            }else{
                filter_results.insert("anonymous".to_string(), false);
            }
        }


        // ### NUMBER ### 
        if args.number.is_some() {
            if basic_packages.iter().any(|bp| {
                args.number.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    (numbermachtes(&bp.calling_number, arg.trim()) ||
                    numbermachtes(&bp.calling_number_additional, arg.trim()) ||
                    numbermachtes(&bp.called_number, arg.trim()) ||
                    numbermachtes(&bp.real_called_number, arg.trim()))
                )
            }){
                filter_results.insert("number".to_string(), true);
            }else{
                filter_results.insert("number".to_string(), false);
            }
        } 


        // ### FROM ### 
        if args.from.is_some() {
            if basic_packages.iter().any(|bp| {
                args.from.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && numbermachtes(&bp.calling_number, arg.trim())
                )
            }){
                filter_results.insert("from".to_string(), true);
            }else{
                filter_results.insert("from".to_string(), false);
            }
        } 


        // ### TO ### 
        if args.to.is_some() {
            if basic_packages.iter().any(|bp| {
                args.to.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && numbermachtes(&bp.called_number, arg.trim())
                )
            }){
                filter_results.insert("to".to_string(), true);
            }else{
                filter_results.insert("to".to_string(), false);
            }
        } 


        // ### ADDITIONAL FROM ### 
        if args.addfrom.is_some() {
            if basic_packages.iter().any(|bp| {
                args.addfrom.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && numbermachtes(&bp.calling_number_additional, arg.trim())
                )
            }){
                filter_results.insert("addfrom".to_string(), true);
            }else{
                filter_results.insert("addfrom".to_string(), false);
            }
        } 


        // ### ADDITIONAL TO ### 
        if args.addto.is_some() {
            if basic_packages.iter().any(|bp| {
                args.addto.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && numbermachtes(&bp.real_called_number, arg.trim())
                )
            }){
                filter_results.insert("addto".to_string(), true);
            }else{
                filter_results.insert("addto".to_string(), false);
            }
        } 


        // ### RELEASE LOCATION ### 
        if args.release_location.is_some() {
            if basic_packages.iter().any(|bp| {
                args.release_location.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && rellocmachtes(&bp.release_location, arg.trim())
                )
            }){
                filter_results.insert("release_location".to_string(), true);
            }else{
                filter_results.insert("release_location".to_string(), false);
            }
        }


        // ### RELEASE CAUSE ### 
        if args.release_cause.is_some() {
            if basic_packages.iter().any(|bp| {
                args.release_cause.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && (bp.release_cause.starts_with(arg.trim()) || (bp.release_cause == "16" && arg.trim().to_lowercase() == "ok"))
                )
            }){
                filter_results.insert("release_cause".to_string(), true);
            }else{
                filter_results.insert("release_cause".to_string(), false);
            }
        }


        // ### TRUNK ### 
        if args.trunk.is_some() {
            if basic_packages.iter().any(|bp| {
                args.trunk.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    (bp.trunk_incoming.to_lowercase().starts_with(&arg.trim().to_lowercase()) ||
                    bp.trunk_outgoing.to_lowercase().starts_with(&arg.trim().to_lowercase()))
                )
            }){
                filter_results.insert("trunk".to_string(), true);
            }else{
                filter_results.insert("trunk".to_string(), false);
            }
        }


        // ### TRUNK IN ### 
        if args.trunk_in.is_some() {
            if basic_packages.iter().any(|bp| {
                args.trunk_in.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && bp.trunk_incoming.to_lowercase().starts_with(&arg.trim().to_lowercase())
                )
            }){
                filter_results.insert("trunk_in".to_string(), true);
            }else{
                filter_results.insert("trunk_in".to_string(), false);
            }
        }


        // ### TRUNK OUT ### 
        if args.trunk_out.is_some() {
            if basic_packages.iter().any(|bp| {
                args.trunk_out.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && bp.trunk_outgoing.to_lowercase().starts_with(&arg.trim().to_lowercase())
                )
            }){
                filter_results.insert("trunk_out".to_string(), true);
            }else{
                filter_results.insert("trunk_out".to_string(), false);
            }
        }

    }



    // ##### Filter CDR if any of the Call-ID flags are given #####
    if args.call_id.is_some() {
    
        // Collects all Basic Packages in the CDR
        let callid_packages: Vec<&CallIdPackage> = cdr_obj.packages
        .iter()
        .filter_map(|p| {
            if let Package::CallIdPackage(cp) = p {
                Some(cp)
            } else {
                None
            }
        })
        .collect();



        // ### CALL ID ### 
        if args.call_id.is_some() {
            if callid_packages.iter().any(|cp| {
                args.call_id.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && cp.call_id.to_lowercase().contains(&arg.trim().to_lowercase())
                )
            }){
                filter_results.insert("call_id".to_string(), true);
            }else{
                filter_results.insert("call_id".to_string(), false);
            }
        }

    }



    // ##### Filter CDR if any of the RTP Package flags are given #####
    if args.rtp_duration.is_some() || args.packets_lost.is_some() || args.avg_jitter.is_some() || args.avg_delay.is_some() || 
       args.bytes_received.is_some() || args.bytes_sent.is_some() || args.packets_received.is_some() || args.packets_sent.is_some() {

        // Collects all RTP Packages in the CDR
        let rtp_packages: Vec<&RtpPackage> = cdr_obj.packages
        .iter()
        .filter_map(|p| {
            if let Package::RtpPackage(rp) = p {
                Some(rp)
            } else {
                None
            }
        })
        .collect();



        // ### RTP Duration ### 
        if args.rtp_duration.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.rtp_duration.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.duration, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The duration constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("rtp_duration".to_string(), true);
            }else{
                filter_results.insert("rtp_duration".to_string(), false);
            }
        } 

        // ### Packets Lost ### 
        if args.packets_lost.is_some() {
                
            if rtp_packages.iter().any(|rp| {
                args.packets_lost.as_ref().unwrap().into_iter().any(|arg| 
                    
                    // Check if User wants to filter by packets or by percentace (custom metric)
                    if !arg.trim().is_empty() && arg.contains("%") {
                        // Percent
                        check_constraint(&arg.replace("%", ""), (rp.packets_lost_percent * 100.0) as u32, 100)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                    }else{
                        // Packets
                        check_constraint(arg, rp.packets_lost, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                    }
                )
            }){
                filter_results.insert("packets_lost".to_string(), true);
            }else{
                filter_results.insert("packets_lost".to_string(), false);
            }
        }

        // ### AVG Jitter ### 
        if args.avg_jitter.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.avg_jitter.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.avg_jitter, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("avg_jitter".to_string(), true);
            }else{
                filter_results.insert("avg_jitter".to_string(), false);
            }
        } 

        // ### AVG Delay ### 
        if args.avg_delay.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.avg_delay.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.avg_delay, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("avg_delay".to_string(), true);
            }else{
                filter_results.insert("avg_delay".to_string(), false);
            }
        } 

        // ### Bytes received ### 
        if args.bytes_received.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.bytes_received.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.bytes_received, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("bytes_received".to_string(), true);
            }else{
                filter_results.insert("bytes_received".to_string(), false);
            }
        } 

        // ### Bytes sent ### 
        if args.bytes_sent.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.bytes_sent.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.bytes_sent, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The  constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("bytes_sent".to_string(), true);
            }else{
                filter_results.insert("bytes_sent".to_string(), false);
            }
        } 

        // ### Packets received ### 
        if args.packets_received.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.packets_received.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.packets_received, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The  constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("packets_received".to_string(), true);
            }else{
                filter_results.insert("packets_received".to_string(), false);
            }
        } 

        // ### Packets sent ### 
        if args.packets_sent.is_some() {
            if rtp_packages.iter().any(|rp| {
                args.packets_sent.as_ref().unwrap().into_iter().any(|arg| 
                    !arg.trim().is_empty() && 
                    check_constraint(arg, rp.packets_sent, 1)
                        .unwrap_or_else(|_| {
                            _ = writeln!(io::stderr(), "[Error] The duration constraint \'{}\' is invalid", arg);
                            std::process::exit(1);
                        })
                )
            }){
                filter_results.insert("packets_sent".to_string(), true);
            }else{
                filter_results.insert("packets_sent".to_string(), false);
            }
        } 
    
    }

        

    // ### HAS PACKAGES ### 
    if args.packages.is_some() {

        if args.packages.as_ref().unwrap().into_iter().any(|arg| 
                !arg.trim().is_empty() && cdr_obj.packages.iter().any(|pkg| pkg.get_identifier() == arg.trim())
        ){
            filter_results.insert("packages".to_string(), true);
        }else{
            filter_results.insert("packages".to_string(), false);
        }
    }



    // ##### Filter CDR if any of the general search flags are given #####
    if args.string.is_some() || args.regex.is_some() {


        // ### STRING ### 
        if args.string.is_some() {
            if args.string.as_ref().unwrap().into_iter().any(|arg| !arg.trim().is_empty() && cdr_buffer.to_lowercase().contains(&arg.to_lowercase()) ) {
                filter_results.insert("string".to_string(), true);
            }else {
                filter_results.insert("string".to_string(), false);
            }
        }



        // ### REGEX ### 
        if args.regex.is_some() {

            if !args.regex.as_ref().unwrap().trim().is_empty() {
                
                match Regex::new(args.regex.as_ref().unwrap()) {
                    Ok(rex) => {
                        if rex.is_match(&cdr_buffer) {
                            filter_results.insert("regex".to_string(), true);
                        }else{
                            filter_results.insert("regex".to_string(), false);
                        }
                    },
                    Err(_e) => {
                        println!("[Error] Unable to parse Regular Expression");
                        std::process::exit(1);
                    }
                }

            }else {
                filter_results.insert("regex".to_string(), false);
            }
        }

    }



    for (filter_name, filter_result) in filter_results.iter_mut() {
        if negated_filters.contains(filter_name.as_str()) {
            *filter_result = !*filter_result;
        }
    }

    // ### Evalutes Package treatment based on Filter joining Method ###
    if filter_results.is_empty() {
        cdr_obj.filter_out = false;
    } else if !args.or_filter {
        // AND
        if filter_results.values().into_iter().all(|x| *x) {
            cdr_obj.filter_out = false;
        }
    } else {
        // OR
        if filter_results.values().into_iter().any(|x| *x) {
            cdr_obj.filter_out = false;
        }
    }

    // // DEBUG
    // print!("\n");
    // for x in &filter_results {
    //     println!("| -> {:?}", x);
    // }
        
}



fn parse_basic_package(length: String, string: &String) -> BasicPackage{

    // println!(" -> BasicPackage: '{}'", string);
    
    let mut basic = BasicPackage::new();

    basic.length = length;

    // Assumes that the Package follows spec and has these exact values
    for (idx, part) in string.split_ascii_whitespace().enumerate(){
        match idx {
            0 => {basic.account = part.to_string()}
            1 => {basic.incoming = part == "1" }
            2 => {
                basic.date = match NaiveDate::parse_from_str(part, "%Y%m%d") {
                    Ok(date) => date,
                    Err(_e) => {
                        _ = writeln!(io::stderr(), "[Error] Unable to parse date '{}'", part);
                        std::process::exit(1);
                    },
                };
            }
            3 => {
                basic.time = match NaiveTime::parse_from_str(part, "%H%M%S") {
                    Ok(time) => time,
                    Err(_e) => {
                        _ = writeln!(io::stderr(), "[Error] Unable to parse time '{}'", part);
                        std::process::exit(1);
                    },
                };
            }
            4 => {basic.duration_conn = part.parse().unwrap_or(0)}
            5 => {basic.duration_conn_ring = part.parse().unwrap_or(0)}
            6 => {basic.duration_total = part.parse().unwrap_or(0)}
            7 => {basic.cdr_generator_ip = hex_to_ip(part)}
            8 => {basic.access_code = part.to_string()}
            9 => {basic.presentation = part.to_string()}
            10 => {basic.calling_number_numbering_plan = part.to_string()}
            11 => {basic.calling_number_category = part.to_string()}
            12 => {basic.calling_number_nature = part.to_string()}
            13 => {basic.calling_number = part.to_string()}
            14 => {basic.calling_number_additional_nature = part.to_string()}
            15 => {basic.calling_number_additional = part.to_string()}
            16 => {basic.called_number_access_type = part.to_string()}
            17 => {basic.called_number_numbering_plan = part.to_string()}
            18 => {basic.called_number_nature = part.to_string()}
            19 => {basic.called_number = part.to_string()}
            20 => {basic.real_called_number_category = part.to_string()}
            21 => {basic.real_called_number_type = part.to_string()}
            22 => {basic.real_called_number_nature = part.to_string()}
            23 => {basic.real_called_number = part.to_string()}
            24 => {basic.billing = part.to_string()}
            25 => {basic.service_code = part.to_string()}
            26 => {

                if part.len() > 1{
                    
                    let release = part.split_at(1);

                    basic.release_location = release.0.to_string(); 

                    // B = Called, F = Calling, L = Local (leave unchanged)
                    basic.release_location = match release.0 {
                        "B" => "CD".to_string(),
                        "F" => "CG".to_string(),
                        _ => release.0.to_string(),
                    };

                    basic.release_cause = match u16::from_str_radix(release.1, 16) {
                        Ok(cause) => cause.to_string(),
                        Err(_e) => {
                            _ = writeln!(io::stderr(), "[Error] Unable to parse Release Cause '{}'", release.1);
                            std::process::exit(1);
                        }
                    }

                }else{
                    _ = writeln!(io::stderr(), "[Error] Release Location is to short '{}'", part);
                    std::process::exit(1);
                }

            }
            27 => {basic.operator_id = part.to_string()}
            28 => {basic.operator_circuits = part.to_string()}
            29 => {basic.trunk_incoming = part.to_string()}
            30 => {basic.trunk_outgoing = part.to_string()}
            31 => {basic.unit = part.to_string()}
            _ => {}
        }
    }

    // println!("{:#?}", basic);
    
    return basic;

}



fn parse_callid_package(length: String, string: &String) -> CallIdPackage{

    // println!(" -> CallIdPackage: '{}'", string);

    return CallIdPackage::new(length, string.to_string());

}



fn parse_rtp_package(length: String, string: &String) -> RtpPackage{

    // println!(" -> RtpPackage: '{}'", string);
    
    let mut rtp = RtpPackage::new();
    let mut additional: Vec<String> = vec![];

    rtp.length = length;

    // Assumes that the Package follows spec and has these exact values
    for (idx, part) in string.split_ascii_whitespace().enumerate(){
        match idx {
            0 => {rtp.duration = part.parse().unwrap_or(0)}
            1 => {rtp.bytes_sent = part.parse().unwrap_or(0)}
            2 => {rtp.bytes_received = part.parse().unwrap_or(0)}
            3 => {rtp.packets_sent = part.parse().unwrap_or(0)}
            4 => {rtp.packets_received = part.parse().unwrap_or(0)}
            5 => {rtp.packets_lost = part.parse().unwrap_or(0)}
            6 => {rtp.avg_jitter = part.parse().unwrap_or(0)}
            7 => {rtp.avg_delay = part.parse().unwrap_or(0)}
            _ => {additional.push(part.to_string())}
        }
    }

    rtp.additional = additional;

    if rtp.packets_received > 0 && rtp.packets_lost > 0 {
        rtp.packets_lost_percent = 100.0 * rtp.packets_lost as f32 / (rtp.packets_received + rtp.packets_lost) as f32
    }

    // println!("{:#?}", rtp);

    return rtp;

}



fn parse_codecs_package(length: String, string: &String) -> CodecsPackage{

    // println!(" -> CodecsPackage: '{}'", string);

    let mut codecs = CodecsPackage::new();
    let mut additional: Vec<String> = vec![];

    codecs.length = length;

    for (idx, part) in string.split_ascii_whitespace().enumerate(){
        match idx {
            0 => {
                codecs.codec = match part {
                    "0" => Codecs::G711u,
                    "3" => Codecs::Gsm,
                    "4" => Codecs::G723,
                    "8" => Codecs::G711a,
                    "9" => Codecs::G722,
                    "18" => Codecs::G729,
                    "96" => Codecs::G726_16,
                    "98" => Codecs::G726_32,
                    "102" => Codecs::G726Wb,
                    "103" => Codecs::Aal2G726_16,
                    "104" => Codecs::Aal2G726_24,
                    "105" => Codecs::Aal2G726_32,
                    "106" => Codecs::Aal2G726_40,
                    "123" => Codecs::Amr,
                    "124" => Codecs::AmrWb,
                    "125" => Codecs::Clearmode,
                    "197" => Codecs::Ilbc,
                    "200" => Codecs::Speex,
                    "254" => Codecs::T38,
                    _ => Codecs::Other(part.to_string())
                }
            }
            1 => {codecs.ptime = part.parse().unwrap_or(0)}
            2 => {codecs.silence_suppression = part.to_string()}
            3 => {codecs.echo_canceller = part.to_string()}
            4 => {codecs.event = part.to_string()}
            _ => {additional.push(part.to_string())}
        }
    }

    codecs.additional = additional;

    // println!("{:#?}", codecs);

    return codecs;

}



fn parse_forking_package(length: String, string: &String) -> ForkingPackage{

    // println!(" -> ForkingPackage: '{}'", string);

    let mut forking = ForkingPackage::new();

    forking.length = length;

    for (idx, part) in string.split_ascii_whitespace().enumerate(){
        match idx {
            0 => {forking.contact = part.to_string()}
            1 => {forking.user_agent = part.to_string()}
            _ => {}
        }
    }

    // println!("{:#?}", forking);

    return forking;

}



fn parse_cdr(cdr_buffer: &String, cdr_obj: &mut CDR) -> Result<bool, String> {

    // Keeps track of the number of CDR Packages
    let mut pkg_cnt: u8 = 0;

    // First Package always starts at 7
    let mut cursor = 7;
    
    // Store CDR Flag Type
    cdr_obj.flag = cdr_buffer.split("$").next().unwrap_or("__").to_string();

    // Store CDR Length
    cdr_obj.length = cdr_buffer.get(3..6).unwrap_or("000").to_string();
    

    while cursor < cdr_buffer.len() {

        // Package Type
        let pkgtype = &cdr_buffer[cursor..cursor+1];

        // Package Length
        let pkglen = cdr_buffer[cursor+1..cursor+4].to_string();

        
        match usize::from_str_radix(pkglen.as_str(), 16) {
            Ok(plen) => {

                // DEBUG: 
                // println!("\n-> \"{}\"-Package; Hex: {}; Len: {}; Pos: {}", pkgtype, pkglenhex, plen, cursor);

                // Move Cursor to beginning of the data in this package
                cursor += 4;

                match pkgtype {
                    "T" => {
                        cdr_obj.packages.push(Package::BasicPackage(parse_basic_package(pkglen, &cdr_buffer[cursor+1..cursor+plen].to_string())));
                    },
                    "Z" => {
                        cdr_obj.packages.push(Package::CallIdPackage(parse_callid_package(pkglen, &cdr_buffer[cursor+1..cursor+plen].to_string())));
                    },
                    "O" => {
                        cdr_obj.packages.push(Package::RtpPackage(parse_rtp_package(pkglen, &cdr_buffer[cursor+1..cursor+plen].to_string())));
                    },
                    "V" => {
                        cdr_obj.packages.push(Package::CodecsPackage(parse_codecs_package(pkglen, &cdr_buffer[cursor+1..cursor+plen].to_string())));
                    },
                    "f" => {
                        cdr_obj.packages.push(Package::ForkingPackage(parse_forking_package(pkglen, &cdr_buffer[cursor+1..cursor+plen].to_string())));
                    },
                    _ => {
                        cdr_obj.packages.push(Package::String(format!("{}{} {}", pkgtype, pkglen, &cdr_buffer[cursor+1..cursor+plen])));
                    }
                }
                
                // Move Cursor to end of package and add 1 for the space between Packages
                cursor += plen+1;
            },
            Err(_e) => {
                return Err(format!("Unable to parse Package Length of \"{}\"-Package", &cdr_buffer[cursor..cursor+1]));
            }
        }
        
        // Stops loop after reaching a set safety limit
        if pkg_cnt > CDR_PACKAGE_LIMIT {
            return Err(format!("Reached CDR Package Limit of {}", CDR_PACKAGE_LIMIT));
        }else{
            pkg_cnt += 1;
        }

    }

    return Ok(true);

}



fn handle_log_line(args: &Args, mut cdr_obj: &mut CDR, line: &String, mut printcsvheader: &mut bool, negated_filters: &HashSet<&str>){

    if line.len() > 3 {
        // Parse CDR and print error on Fail
        if let Err(err) = parse_cdr(&line, &mut cdr_obj) {
            _ = writeln!(io::stderr(), "[Error] {}", err);
        }
        
        filter_cdr(args, &mut cdr_obj, &line, negated_filters);
        
        color_print_cdr(args, &mut cdr_obj, &line, &mut printcsvheader);
        
    }

    // Always Resets Line to eliminate "carry-over of leftover Data"
    cdr_obj.reset();

    if SHOULD_STOP.load(Ordering::Relaxed){
        print!("{}", "".normal());
        std::io::stdout().flush().expect("");
        std::process::exit(0);
    }

}




fn main() {

    let matches = Args::command().get_matches();

    let mut negated_filters: HashSet<&str> = HashSet::new();

    if let Some(not_indices) = matches.indices_of("not_filter") {
        if let Some(not_index) = not_indices.into_iter().next() {

            let filter_ids = [
                "flag", "incoming", "outgoing", "date", "time", "duration", "anonymous",
                "number", "from", "to", "addfrom", "addto", "release_location",
                "release_cause", "trunk", "trunk_in", "trunk_out", "call_id",
                "rtp_duration", "packets_lost", "avg_jitter", "avg_delay", "bytes_received",
                "bytes_sent", "packets_received", "packets_sent", "packages", "string",
                "regex"
            ];

            for id in filter_ids {
                if let Some(indices) = matches.indices_of(id) {
                    if let Some(first_index) = indices.into_iter().next() {
                        if first_index > not_index {
                            negated_filters.insert(id);
                        }
                    }
                }
            }
        }
    }

    let mut args = Args::from_arg_matches(&matches).expect("Failed to parse args");
    let mut cdr_obj: CDR = CDR::new(); 
    let mut printcsvheader = true;


    // Define what should happen on CTRL+C
    ctrlc::set_handler(move || {
        _ = writeln!(io::stdout(), "{}\n", "".normal());
        SHOULD_STOP.store(true, Ordering::Relaxed);
        // Backup if the stop in handle_log_line does not catch
        sleep(Duration::from_secs(1));
        std::process::exit(0);
    }).expect("Error setting Ctrl-C handler");


    // Handle cases without Search arguments & multiple Files

    // println!("String: {:?}", args.rg_pattern);
    // println!("Input : {:?}\n", args.input_file);
    if args.rg_pattern.as_ref().is_some_and(|x| PathBuf::from(x).exists()) {
        
        if args.input_file.is_some() && args.input_file.as_ref().unwrap().len() > 0 {
            let mut files: Vec<PathBuf> = vec![PathBuf::from(args.rg_pattern.as_ref().unwrap())];
            files.append(&mut args.input_file.unwrap());

            args.input_file = Some(files);
        }else{
            args.input_file = Some(vec![PathBuf::from(args.rg_pattern.as_ref().unwrap())]);
        }

        args.rg_pattern = Some("".to_string());

    }
    // println!("String: {:?}", args.rg_pattern);
    // println!("Input : {:?}", args.input_file);


    // Checks if a file path is provided
    match args.input_file {
        None => {

            // ### Method 1: Read stdin if there is Data ###

            // Checks if stdin is empty and terminate in case
            if atty::is(atty::Stream::Stdin){
                _ = writeln!(io::stdout(), "{} {}", "Usage:".green(), "cgrep [RG_PATTERN] [INPUT_FILE] [OPTIONS] \nTry 'cgrep -h' or 'cgrep --help' for more information.");
                return;
            }

            // Read and process stdin 
            let mut line = String::new();

            // Read line by line while reusing the same line var -> more efficient
            while io::stdin().lock().read_line(&mut line).is_ok_and(|x| x != 0) {

                line = line.strip_suffix("\r\n")
                            .or(line.strip_suffix("\n"))
                            .unwrap_or(&line).to_string();

                handle_log_line(&args, &mut cdr_obj, &line, &mut printcsvheader, &negated_filters);

                line.clear();

            }

        },

        Some(ref files) => {

            // Check if file path and stdin are provided an warn the user
            if !atty::is(atty::Stream::Stdin){
                _ = writeln!(io::stdout(), "[Warning] Avoid passing cgrep a file path and pipeing something into it! Continuing with the Filepath...");
            }

            // Checks if it should enable follow mode 
            if !args.follow {

                // Check if all filepaths exist
                for path in files {
                    if !path.exists() {
                        _ = writeln!(io::stderr(), "[Error] This file doesn't exist: \'{}\'", path.display());
                        std::process::exit(1);
                    }
                }


                if args.rg_pattern.as_ref().is_some_and(|x| x.len() > 0) {

                    // ### Method 2: Search using grep and color output ###

                    // Check if ripgrep is installed
                    if which("rg").is_err(){
                        _ = writeln!(io::stderr(), "\n[Error] Unable to execute `rg` (ripgrep) command. Please make sure it is installed and in PATH\n        Install instructions: https://github.com/BurntSushi/ripgrep/blob/master/README.md#installation");
                        std::process::exit(1);
                    }


                    let ripgrep = Command::new("rg")
                        .arg("-IN") // Hides Filename & Line Numbering
                        .arg("--trim") // Removes excess whitespaces
                        .arg("--color=never") // Disables colored output
                        .arg("--no-heading") // Removes NL between files
                        .arg("--ignore-case") // Makes search Case-Insensitive
                        .arg("--sort=path") // Sorts Output by Filepath (gives up parallelism, but is ordered)
                        .arg(args.rg_pattern.as_ref().unwrap())
                        .args(files.into_iter())
                        .output();

                    
                    // Check if execution failed and terminate
                    if ripgrep.as_ref().is_err() {
                        _ = writeln!(io::stderr(), "[Error] Unable to invoke ripgrep (rg): \'{}\'", ripgrep.as_ref().unwrap_err());
                        std::process::exit(1);
                    }
                    
                    // Check if rg ExitValue is ok (returns 1 if nothing was found)
                    if ripgrep.as_ref().is_ok_and(|o| o.status.success()) {

                        // Converts stdout to Text
                        match String::from_utf8(ripgrep.unwrap().stdout) {
                            Ok(stdout) => {
                                // Handle every line returned from ripgrep
                                for line in stdout.split("\n") {

                                    handle_log_line(&args, &mut cdr_obj, &line.to_string(), &mut printcsvheader, &negated_filters);

                                }
                            }
                            Err(e) => {
                                _ = writeln!(io::stderr(), "[Error] Unable to read output of ripgrep: \'{}\'", e);
                                std::process::exit(1);
                            }
                        }
                    }
                    
                    std::process::exit(0);
                    
                }


                
                // ### Method 3: Read all files normally ###

                for path in files {

                    // Check if File is uncompressed
                    if path.file_name().unwrap_or(OsStr::new("")).to_string_lossy().contains(".gz") {
                        _ = writeln!(io::stderr(), "[Error] Compressed files are not supported.");
                        std::process::exit(1);
                    }

                    
                    if let Ok(file) = fs::File::open(path) {

                        let mut reader: Box<dyn BufRead> = Box::new(BufReader::new(file));
                        let mut line = String::new();

                        
                        // Read line by line while reusing the same line var -> more efficient
                        while reader.read_line(&mut line)
                                    .or_else(|e| {
                                        if e.kind() == ErrorKind::InvalidData {
                                            line = "".to_string();
                                            return Ok(1)
                                        }else {
                                            return Err(e);
                                        }
                                    })
                                    .is_ok_and(|x| x != 0) 
                        {

                            line = line.strip_suffix("\r\n")
                                        .or(line.strip_suffix("\n"))
                                        .unwrap_or(&line).to_string();

                            handle_log_line(&args, &mut cdr_obj, &line, &mut printcsvheader, &negated_filters);

                            line.clear();

                        }

                    }else {
                        _ = writeln!(io::stderr(), "[Error] Unable to open file '{}'", path.display());
                    }
                }


            }else{
                
                // ### Method 4: Tail file and hot reload ### 

                if files.len() < 1 {
                    _ = writeln!(io::stderr(), "[Error] No files provided.");
                    std::process::exit(1);
                }

                if files.len() > 1 {
                    _ = writeln!(io::stderr(), "[Error] Following of multiple files is not supported.");
                    std::process::exit(1);
                }

                if args.rg_pattern.as_ref().is_some_and(|x| x.len() > 0) {
                    _ = writeln!(io::stderr(), "[Error] Cannot use general ripgrep search in follow mode; Please use filters like `-n <number>` to filter CDRs");
                    std::process::exit(1);
                }

                let path: &PathBuf;

                match files.iter().next() {
                    Some(file) => {
                        path = file;
                    }
                    None => {
                        _ = writeln!(io::stderr(), "[Error] Invalid path provided");
                        std::process::exit(1);
                    }
                }

                // Get File
                let mut fpos = std::fs::File::open(&path).expect("[Error] Couldn't read file");

                // Get end of file position and save it in Atomic Int (Thread-safe; needed for Watcher Event-Handlers)
                let pos = Arc::new(AtomicU64::new(fpos.metadata().expect("[Error] Couldn't read file length").len()));
                
                // Clone Path so that the watcher can have the original object
                let eventlistenerpath: PathBuf = path.clone();
                let watcherpath: PathBuf = path.clone();
                let mut cdr_obj_clone: CDR = cdr_obj.clone();
                let args_clone: Args = args.clone();
                let negated_filters_clone = negated_filters.clone();

                // Define Watcher
                let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                    
                    match res {
                        Ok(_event) => {

                            // println!("::w:: Event: {:?}", _event); // DEBUG
                            
                            match _event.kind {
                                
                                // If Event says that file was closed after writing, and it exists, read new characters
                                // Using Close(Write) Event, because Data(Change) leads to race conditions with the file save mechanism
                                EventKind::Access(AccessKind::Close(AccessMode::Write)) => {

                                    if Path::new(&eventlistenerpath).exists() {

                                        let mut f = std::fs::File::open(&eventlistenerpath).expect("[Error] Couldn't read file");
                                        
                                        let lastpos = pos.load(Ordering::SeqCst);
                                        let curpos = f.metadata().expect("Generic Error").len();
                                        let mut next_pos = lastpos;

                                        // println!("::w:: Last: {:?} Cur: {:?}", lastpos, curpos); // DEBUG
                                        
                                        
                                        // ignore any event that didn't change the pos (file actually not modified)
                                        if !(curpos == lastpos) {
                                            
                                            // Only proceed if file hasn't been truncated, otherwise start at the beginning
                                            if curpos < lastpos {
                                                // println!("::w:: Size reset!"); // DEBUG
                                                next_pos = 0; 

                                            }else{

                                                // Set cursor to lastpos
                                                f.seek(std::io::SeekFrom::Start(lastpos)).expect("Generic Error");
                                                
                                                // Read from lastpos to current end of file
                                                let mut reader: Box<dyn BufRead> = Box::new(BufReader::new(&f));
                                                let mut line = String::new();

                                                // Pass every line to our filtering function
                                                while reader.read_line(&mut line)
                                                    .or_else(|e| {
                                                        if e.kind() == ErrorKind::InvalidData {
                                                            line = "".to_string();
                                                            return Ok(1)
                                                        }else {
                                                            return Err(e);
                                                        }
                                                    })
                                                    .is_ok_and(|x| x != 0) 
                                                {   
                                                    let line_bytes_count = line.len();
                                                    let original_line_for_check = line.clone();

                                                    let trimmed_line = line.strip_suffix("\r\n")
                                                                .or(line.strip_suffix("\n"))
                                                                .unwrap_or(&line).to_string();

                                                    let mut is_complete = true;
                                                    // A line is potentially incomplete if it's the last one in the buffer and doesn't have a newline.
                                                    if !original_line_for_check.ends_with('\n') {
                                                        if trimmed_line.len() > 6 {
                                                            if let Ok(cdr_len) = usize::from_str_radix(&trimmed_line[3..6], 16) {
                                                                if trimmed_line.len() < cdr_len {
                                                                    is_complete = false;
                                                                }
                                                            }
                                                        } else if !trimmed_line.is_empty() {
                                                            is_complete = false;
                                                        }
                                                    }

                                                    if is_complete {
                                                        handle_log_line(&args_clone, &mut cdr_obj_clone, &trimmed_line, &mut printcsvheader, &negated_filters_clone);
                                                        next_pos += line_bytes_count as u64;
                                                    } else {
                                                        // Incomplete line, stop processing and don't update pos past this point.
                                                        break;
                                                    }

                                                    line.clear();
                                                }

                                            }
                                            
                                            // println!("::w:: Store next pos: {:?} -> {:?}", lastpos, next_pos); // DEBUG
                                            
                                            // Update lastpos
                                            pos.store(next_pos, Ordering::SeqCst);

                                        }
                                    }

                                }

                                // The watcher also needs to reset its position when a file is removed and recreated
                                EventKind::Remove(_) => {
                                    pos.store(0, Ordering::SeqCst);
                                }
                                _ => { }
                            }

                        }
                        Err(_error) => {
                            _ = writeln!(io::stderr(), "{_error:?}");
                            thread::sleep(time::Duration::from_millis(1000));
                        }
                    }
                }).expect("Generic Error");



                
                // Start watching the given path. Calls previously defined Code on Event Trigger
                watcher.watch(Path::new(&watcherpath), RecursiveMode::Recursive).expect("Generic Error");


                let mut size;
                let mut lastsize: u64 = 0;
                let mut failcnt: u8 = 0;

                // Continuously keep checking if the file is deleted/moved and try to rewatch the same path when it exists again
                loop {

                    if Path::new(&watcherpath).exists() {

                        fpos = std::fs::File::open(&watcherpath).expect("[Error] Couldn't read file");
                        size = fpos.metadata().expect("[Error] Couldn't read filesize").len();
                        
                        // println!(":: Size draußen: {:?} -> {:?} ", lastsize, size); // DEBUG
                        
                        // grnti File was recreated, re-watch
                        if size < lastsize {
                            let _ = watcher.unwatch(Path::new(&watcherpath));

                            watcher.watch(Path::new(&watcherpath), RecursiveMode::Recursive).expect("Generic Error");   
                            // println!(":: Set up new watcher ") // DEBUG 
                        }

                        lastsize = size;

                        // println!(":: 5s ");
                        thread::sleep(time::Duration::from_millis(5000));

                    }else{
                        
                        // println!(":: File gone "); // DEBUG
                        thread::sleep(time::Duration::from_millis(1000));
                        failcnt += 1;

                        if failcnt >= 15 {
                            _ = writeln!(io::stdout(), "[INFO] File was moved/deleted and not recreated");
                            break; 
                        }
                    }
                }

            }
        }
    }
}
