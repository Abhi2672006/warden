content = r"""% ============================================================
%  GNDEC Midterm Progress Report
%  VAPT Tool with Real-World Threat Intelligence
%  Student: Abhishek Kumar  |  URN: 2302458
%  Compile: pdflatex midterm_report_v3.tex  (run TWICE)
% ============================================================
\documentclass[12pt,a4paper]{report}

\usepackage[a4paper,top=1in,bottom=1in,left=1.25in,right=1in,headheight=15pt]{geometry}
\usepackage{graphicx,float,booktabs,longtable,array,xcolor,listings,fancyhdr}
\usepackage{setspace,titlesec,tocloft,hyperref,parskip,enumitem,caption}
\usepackage{amsmath,amssymb,multirow,tabularx,ragged2e,subcaption,tcolorbox}
\usepackage{mdframed,microtype}
\graphicspath{{diagrams/}}

\tcbuselibrary{skins,breakable}

\definecolor{navyblue}{RGB}{26,26,46}
\definecolor{codeblue}{RGB}{41,128,185}
\definecolor{codegray}{RGB}{240,240,240}
\definecolor{critred}{RGB}{231,76,60}
\definecolor{darkgrey}{RGB}{80,80,80}
\definecolor{termbg}{RGB}{18,18,18}
\definecolor{termfg}{RGB}{204,204,204}
\definecolor{browserbg}{RGB}{248,249,250}
\definecolor{browserbar}{RGB}{232,234,237}

%% Terminal box (like the friend's report)
\newtcolorbox{termbox}[1]{
  colback=termbg, colframe=darkgrey, colupper=termfg,
  fontupper=\ttfamily\small, left=6pt, right=6pt, top=4pt, bottom=4pt,
  title={\textcolor{white}{\texttt{Terminal --- #1}}},
  attach boxed title to top left={yshift=-2mm,xshift=4mm},
  boxed title style={colback=darkgrey},
  breakable
}

%% Browser box
\newtcolorbox{browserbox}[1]{
  colback=white, colframe=gray!60, left=6pt, right=6pt, top=4pt, bottom=4pt,
  title={\textcolor{black!70}{\small\texttt{#1}}},
  attach boxed title to top left={yshift=-2mm,xshift=4mm},
  boxed title style={colback=browserbar,colframe=gray!60},
  breakable
}

%% Editor box
\newtcolorbox{editorbox}[1]{
  colback=gray!5, colframe=gray!40, fontupper=\ttfamily\small,
  left=6pt, right=6pt, top=4pt, bottom=4pt,
  title={\small\texttt{#1}},
  attach boxed title to top left={yshift=-2mm,xshift=4mm},
  boxed title style={colback=gray!20,colframe=gray!40},
  breakable
}

\lstset{backgroundcolor=\color{codegray},basicstyle=\ttfamily\footnotesize,
  keywordstyle=\color{codeblue}\bfseries,commentstyle=\color{darkgrey}\itshape,
  stringstyle=\color{critred},breaklines=true,frame=single,rulecolor=\color{codeblue},
  numbers=left,numberstyle=\tiny\color{darkgrey},xleftmargin=1.5em,language=Python,
  aboveskip=8pt,belowskip=8pt}

\titleformat{\chapter}[display]
  {\normalfont\large\bfseries\centering}
  {CHAPTER \thechapter}{0pt}{\Large\bfseries\MakeUppercase}
\titlespacing*{\chapter}{0pt}{10pt}{20pt}
\titleformat{\section}{\normalfont\large\bfseries}{\thesection}{0.6em}{}
\titleformat{\subsection}{\normalfont\normalsize\bfseries}{\thesubsection}{0.6em}{}
\titleformat{\subsubsection}{\normalfont\normalsize\itshape}{\thesubsubsection}{0.6em}{}

\pagestyle{fancy}\fancyhf{}
\fancyhead[L]{\small\textit{VAPT Tool with Real-World Threat Intelligence}}
\fancyhead[R]{\small\textit{Midterm Report --- GNDEC}}
\fancyfoot[C]{\small\thepage}
\renewcommand{\headrulewidth}{0.4pt}

\setstretch{1.4}
\captionsetup{font=small,labelfont=bf}
\hypersetup{colorlinks=true,linkcolor=navyblue,urlcolor=codeblue,citecolor=codeblue}

\newcommand{\autoimg}[4]{%
  \begin{figure}[H]\centering
  \includegraphics[width=#4\textwidth,keepaspectratio]{#1}
  \caption{#2}\label{#3}\end{figure}}

\begin{document}
\pagenumbering{gobble}

%% =========================================================
%%  COVER PAGE
%% =========================================================
\begin{titlepage}\thispagestyle{empty}\begin{center}
\vspace*{0.6cm}
{\normalsize\itshape A Midterm Progress Report}\\[0.3em]
{\normalsize\itshape on}\\[0.8em]
{\fontsize{20}{24}\selectfont\bfseries
VAPT TOOL WITH REAL-WORLD\\[0.2em]THREAT INTELLIGENCE}\\[0.5em]
{\fontsize{13}{16}\selectfont
An Automated Vulnerability Assessment and Penetration Testing System}

\vspace{0.6cm}
{\normalsize\bfseries
Submitted in partial fulfillment of the requirements for the award of\\[0.2em]
the degree of}
\vspace{0.4cm}

{\large\bfseries BACHELOR OF TECHNOLOGY}\\[0.3em]
{\large Computer Science and Engineering}

\vspace{0.7cm}\hrule height 0.5pt\vspace{0.6cm}

{\normalsize\bfseries SUBMITTED BY}\\[0.5em]
{\large\bfseries Abhishek Kumar}\\[0.2em]
{\normalsize URN: 2302458}

\vspace{0.6cm}
{\normalsize\bfseries UNDER THE GUIDANCE OF}\\[0.4em]
{\normalsize Er.\ [Guide Name]}\\[0.1em]
{\normalsize Assistant Professor, Dept.\ of CSE}

\vspace{0.4cm}
{\normalsize (NOVEMBER 2026)}

\vspace{0.6cm}\hrule height 0.5pt\vspace{0.5cm}

\includegraphics[width=4.5cm]{gndec_logo.png}

\vspace{0.5cm}
{\large\bfseries Department of Computer Science and Engineering}\\[0.3em]
{\Large\bfseries GURU NANAK DEV ENGINEERING COLLEGE,}\\
{\Large\bfseries LUDHIANA}
\end{center}\end{titlepage}

%% =========================================================
%%  FRONT MATTER
%% =========================================================
\pagenumbering{roman}\setcounter{page}{1}

\chapter*{Certificate}\addcontentsline{toc}{chapter}{Certificate}
\thispagestyle{fancy}

This is to certify that the Midterm Progress Report entitled
\textbf{``VAPT Tool with Real-World Threat Intelligence -- An Automated Vulnerability
Assessment and Penetration Testing System''}
submitted by \textbf{Abhishek Kumar (URN: 2302458)} in partial fulfillment of the
requirements for the award of the degree of \textbf{Bachelor of Technology in
Computer Science and Engineering} at Guru Nanak Dev Engineering College, Ludhiana
represents satisfactory mid-term progress.

\vspace{3cm}
\begin{tabular}{p{6cm} p{6cm}}
\textbf{Project Guide:} & \textbf{HOD:} \\[1.8cm]
\underline{\hspace{4.5cm}} & \underline{\hspace{4.5cm}} \\[0.3em]
Er.\ [Guide Name] & Prof.\ [HOD Name] \\
Department of CSE & Department of CSE \\
GNDEC, Ludhiana & GNDEC, Ludhiana \\
\end{tabular}
\newpage

\chapter*{Acknowledgement}\addcontentsline{toc}{chapter}{Acknowledgement}
\thispagestyle{fancy}

I express my sincere gratitude to my project guide \textbf{Er.\ [Guide Name]},
Assistant Professor, Department of Computer Science and Engineering, GNDEC Ludhiana,
for their invaluable guidance and constant encouragement throughout this project.

I am grateful to the \textbf{Head of Department, Dept.\ of CSE, GNDEC Ludhiana}
for providing the laboratory infrastructure and VirtualBox virtual machines required
for safe, isolated penetration testing.

Special thanks to the open-source communities behind \textbf{Nmap},
\textbf{NIST NVD}, and \textbf{CISA KEV} for freely providing world-class
security intelligence data.

\vspace{2cm}
\begin{flushright}
\textbf{Abhishek Kumar}\\
URN: 2302458\\
B.Tech CSE, 2023--2027\\
GNDEC, Ludhiana\\
November 2026
\end{flushright}
\newpage

\chapter*{Abstract}\addcontentsline{toc}{chapter}{Abstract}
\thispagestyle{fancy}

Conventional vulnerability scanners report CVE identifiers and CVSS scores but provide
no real-world context about how those vulnerabilities have been weaponised. This project
designs and implements a \textbf{four-stage automated VAPT pipeline} in Python that
closes this gap. The pipeline uses Nmap for service-version detection, queries the NIST
NVD API with a novel two-strategy CVE lookup, cross-references findings against the
CISA Known Exploited Vulnerabilities (KEV) catalog, correlates findings with
documented real-world attacks, and produces a colour-coded prioritised HTML report.

Tested against Metasploitable2 (a deliberately vulnerable Linux VM at 192.168.56.101),
the tool discovered 30 open TCP ports, collected 259 CVEs, identified 6 actively
exploited CVEs (CISA KEV), matched 14 famous real-world attacks including WannaCry
and Shellshock, and produced a 153\,KB self-contained HTML report in under one second.
Attack chain detection is planned as a post-midterm enhancement.

\vspace{0.4cm}
\noindent\textbf{Keywords:} VAPT, CVE, CVSS, NVD, CISA KEV, Nmap, Python,
Threat Intelligence, Metasploitable2, Incident Correlation

\newpage

\tableofcontents\newpage
\listoffigures\newpage
\listoftables\newpage

\pagenumbering{arabic}

%% =========================================================
\chapter{Introduction}
%% =========================================================

The VAPT Tool with Real-World Threat Intelligence is a Python-based automated
vulnerability assessment pipeline designed for authorised network security testing.
Traditional VAPT tools report raw CVE identifiers and CVSS scores but leave the
analyst to manually research how those vulnerabilities have been exploited in the real
world. This project bridges that gap by automatically linking every discovered
vulnerability to documented real-world attacks, threat actors, and known exploitation
status -- and presenting the results in a colour-coded, prioritised HTML report that
any security engineer can act on immediately.

The project is implemented as four independent Python scripts, each responsible for one
stage of the pipeline. This modular design makes each stage easy to develop, test and
replace. Configuration requires no installation beyond Python and Nmap; a single
command runs any stage and all results are stored as plain JSON files, making the
pipeline transparent and auditable.

\section{Overview}

A Vulnerability Assessment and Penetration Testing (VAPT) workflow has three
essential steps: \emph{discover} what is running on the target, \emph{identify}
which known vulnerabilities affect those services, and \emph{report} the findings
in a way that guides remediation. Existing free tools handle the first step well
but provide limited help with the second and almost none with the third.

This project automates all three steps with live threat intelligence data:
\begin{enumerate}[leftmargin=1.5cm]
\item \textbf{Scanning} -- Nmap is run programmatically to detect open TCP ports,
      service names, version strings, and CPE identifiers on the target.
\item \textbf{Enrichment} -- The NIST NVD API is queried for every service to retrieve
      CVE identifiers, CVSS scores, and descriptions; the CISA KEV catalog is
      cross-referenced to flag actively exploited vulnerabilities.
\item \textbf{Incident correlation} -- Findings are matched against a curated dataset
      of ten famous real-world cyberattacks, adding threat actor names, incident
      narratives, and remediation steps.
\item \textbf{Reporting} -- A self-contained HTML file is generated with an executive
      summary dashboard and a fully detailed findings table.
\end{enumerate}

\subsection{Background and Motivation}

Vulnerability Assessment and Penetration Testing is now mandatory in standards such as
PCI-DSS, ISO 27001, and the NIST Cybersecurity Framework. Despite this, most
organisations that cannot afford commercial tools such as Nessus (USD 3,000+/year)
fall back to Nmap alone, which discovers open ports but provides no CVE lookup, no
exploitation context, and no actionable report.

A specific problem motivated this project. When an analyst sees the finding ``Port 445,
SMBv1, CVE-2017-0144, CVSS 9.3'', they need additional research to understand that
this was the exact vulnerability exploited by the WannaCry ransomware in 2017,
affecting more than 200,000 machines in 150 countries, including NHS UK hospitals.
No free tool makes this connection automatically. This project is designed to make
that connection -- and twelve others like it -- without any manual research.

\subsection{Scope of the Project}

The scope at the midterm stage covers:
\begin{itemize}[leftmargin=1.5cm]
\item TCP port scanning using Nmap service-version detection (\texttt{-sV -T4 --open}).
\item CVE lookup from the NIST NVD API v2.0 using a two-strategy algorithm
      (CPE-based search with a keyword fallback).
\item Filtering to CVEs with CVSS $\geq 4.0$ and retaining the top 15 per port.
\item Cross-referencing all CVEs against the CISA KEV catalog (1,808 entries) with
      $O(1)$ lookup.
\item Incident correlation against ten hand-curated real-world attacks with threat actor
      attribution.
\item Self-contained HTML threat report generation with no external dependencies.
\end{itemize}

Deliberately kept out of scope (post-midterm): multi-step attack chain detection,
UDP scanning, authenticated scans, web-application testing, and a Flask web interface.

\subsection{Key Features}

\textbf{Two-strategy CVE lookup}\\
A CPE-based query is attempted first; if it returns zero results, a keyword search using
the cleaned product and version string is used as fallback. This catches services such
as vsftpd 2.3.4 that return no results with CPE but are correctly resolved with keywords.

\textbf{CISA KEV integration}\\
The CISA Known Exploited Vulnerabilities catalog -- the definitive US government list
of CVEs actively used in attacks -- is downloaded once per run and held in an in-memory
set for $O(1)$ lookup against all discovered CVEs.

\textbf{Real-world incident correlation}\\
Findings are matched to documented attacks by CVE identifier (primary) or service name
(fallback), attaching threat actor names, incident dates, estimated impact, and Metasploit
module references.

\textbf{Prioritised HTML report}\\
The report is sorted by effective severity (KEV $>$ CVSS 9+ $>$ CVSS 7+), colour-coded
in red/orange/yellow/green, and self-contained -- a single \texttt{report.html} file that
opens in any browser with no external dependencies.

\textbf{Modular pipeline}\\
Each of the four stages is an independent Python script. Stages communicate through
plain JSON files, so any stage can be re-run, skipped, or replaced without affecting the
others.

\textbf{Zero agent-side exploitation}\\
The tool only discovers and classifies vulnerabilities; it does not exploit them. It is
safe to run against any authorised target.

\section{Objectives}

The project has three focused objectives. Each produces a testable, working component,
and together they deliver a complete VAPT intelligence tool.
\begin{enumerate}[leftmargin=1.8cm,label=\textbf{O\arabic*.}]
\item \textbf{Automated Vulnerability Scanning with Live Threat Intelligence:}
      Build a scanner that identifies all open TCP ports and running services on a
      target, retrieves CVEs for each service from the NIST NVD API, and flags
      actively exploited CVEs using the CISA KEV catalog.

\item \textbf{Real-World Incident Correlation Engine:}
      Develop a correlation engine that matches each finding to documented
      real-world cyberattacks, providing threat actor attribution, historical context,
      Metasploit references, and actionable remediation steps.

\item \textbf{Prioritised Human-Readable Remediation Report:}
      Generate a colour-coded, self-contained HTML report that ranks findings by
      effective severity and real-world exploitability, so an analyst can focus on the
      highest-risk items first.
\end{enumerate}

\subsection{Mapping of Objectives to Deliverables}

Table~\ref{tab:objectives} lists, for each objective, what is delivered and how
completion is verified.

\begin{table}[H]\centering
\caption{Objectives, deliverables and verification}\label{tab:objectives}
\begin{tabular}{p{0.8cm} p{5.0cm} p{4.5cm} p{3.5cm}}
\toprule
\textbf{Obj.} & \textbf{Deliverable} & \textbf{Verified by} & \textbf{Status}\\
\midrule
O1 & \texttt{scanner.py} + \texttt{enricher.py}; \texttt{scan\_findings\_enriched.json} with CVE list and KEV flags &
     30 open ports, 259 CVEs, 6 KEV flags on Metasploitable2; TC-01--TC-12 &
     Complete \\[6pt]
O2 & \texttt{incident\_matcher.py}; \texttt{master\_report.json} with incident records &
     14 matches across 11 ports; TC-13--TC-15 &
     Complete \\[6pt]
O3 & \texttt{report\_generator.py}; \texttt{report.html} &
     153\,KB self-contained file; TC-16--TC-17 &
     Complete \\
\bottomrule
\end{tabular}
\end{table}

\section{Organisation of the Report}

Chapter~2 lists the software and hardware requirements of the project. Chapter~3
defines the problem and describes each module and its functionality. Chapter~4 presents
the detailed software design, including the design solution for each objective and all
supporting diagrams. Chapter~5 describes the testing techniques and lists the test cases.
Chapter~6 reports the progress of the work completed at mid-term. Chapter~7 presents
the terminal and HTML output screens. The report ends with the list of references in
Chapter~8.

%% =========================================================
\chapter{System Requirements}
%% =========================================================

The VAPT tool is intentionally light on requirements. It runs as a command-line
program on the analyst's workstation during a security assessment and produces a
static HTML report. No server, database, or authentication system is needed either
by the tool or by the generated report.

\section{Software Requirements}

Table~\ref{tab:swreq} lists the software required to develop and run the tool, and
Table~\ref{tab:libraries} lists the Python libraries used.

\begin{table}[H]\centering
\caption{Software requirements}\label{tab:swreq}
\begin{tabular}{p{3.5cm} p{9cm}}
\toprule
\textbf{Component} & \textbf{Specification}\\
\midrule
Operating System & Kali Linux 2024 (primary); Ubuntu 22.04 or any Linux distribution\\
Python Runtime & Python 3.11 or later (ES modules, type hints)\\
Network Scanner & Nmap 7.94 or later\\
Code Editor & Visual Studio Code or any equivalent editor\\
Version Control & Git, with GitHub for remote hosting\\
API Access & NIST NVD API key (free registration at nvd.nist.gov)\\
Virtualisation & Oracle VirtualBox 7.0+ for Metasploitable2 test VM\\
Report Viewer & Any modern browser (Chrome, Firefox, Edge)\\
\bottomrule
\end{tabular}\end{table}

\begin{table}[H]\centering
\caption{Python libraries used by the tool}\label{tab:libraries}
\begin{tabular}{p{3cm} p{10cm}}
\toprule
\textbf{Library} & \textbf{Purpose}\\
\midrule
\texttt{python-nmap} & Python wrapper around the Nmap binary; parses XML scan output into structured dicts\\
\texttt{requests} & HTTP client for NIST NVD API v2.0 and CISA KEV catalog downloads\\
\texttt{json} (stdlib) & Read/write all inter-stage JSON data files\\
\texttt{re} (stdlib) & Clean version strings; remove OS-specific build suffixes\\
\bottomrule
\end{tabular}\end{table}

\subsection{Role of Each Software Component}

Each item in Table~\ref{tab:swreq} was selected to keep the project simple and free.

\textbf{Kali Linux} is chosen as the primary OS because it ships with Nmap, Python 3
and common security tools pre-installed, eliminating setup time.

\textbf{Python 3.11} is used because it offers fast development, readable code, an
excellent standard library for JSON and HTTP, and wide availability on all platforms.

\textbf{Nmap} is the de facto standard for network discovery. The \texttt{python-nmap}
wrapper allows the scan to be launched and parsed from within a Python script without
spawning a shell or parsing raw text.

\textbf{NIST NVD API v2.0} is the authoritative, free, machine-readable source of
all published CVE records. The API returns CVSS scores, descriptions, CPE applicability
statements, and reference links for every CVE.

\textbf{CISA KEV} is a US government catalog of CVEs that are \emph{actively}
exploited in real attacks. It is freely downloadable as a JSON file and updated
continuously. Cross-referencing against KEV identifies which of the discovered CVEs
are highest priority.

\subsection{Why Only a Few Libraries}

Every external library adds code that must be downloaded, trusted and maintained.
For this reason the tool depends on only two non-standard libraries
(\texttt{python-nmap} and \texttt{requests}), both of which are mature, widely audited
and available via \texttt{pip}. All other functionality -- JSON handling, HTTP parsing,
string processing, file I/O -- uses Python's standard library, which requires no
installation and introduces no supply-chain risk.

\section{Hardware Requirements}

\begin{table}[H]\centering
\caption{Hardware requirements}\label{tab:hwreq}
\begin{tabular}{p{3.5cm} p{9cm}}
\toprule
\textbf{Component} & \textbf{Specification}\\
\midrule
Processor & Intel Core i3 / AMD Ryzen 3 or above (any 64-bit CPU)\\
RAM & 4\,GB minimum; 8\,GB recommended (to run Metasploitable2 VM simultaneously)\\
Storage & 10\,GB free space (Kali Linux, Python, Nmap, VirtualBox, project files)\\
Network Interface & Ethernet or Wi-Fi adapter; must support host-only networking in VirtualBox\\
Display & 1366\,$\times$\,768 or higher resolution\\
Internet & Required for NIST NVD API calls and CISA KEV download\\
\bottomrule
\end{tabular}\end{table}

\section{Test Environment}

The tool was developed and tested against Metasploitable2, a deliberately vulnerable
Linux virtual machine maintained by Rapid7 for safe penetration testing practice.

\begin{table}[H]\centering
\caption{Test target specifications (Metasploitable2 VM)}\label{tab:target}
\begin{tabular}{p{4cm} p{9cm}}
\toprule
\textbf{Parameter} & \textbf{Value}\\
\midrule
VM Name & Metasploitable2\\
IP Address & 192.168.56.101 (VirtualBox host-only network)\\
Operating System & Ubuntu 8.04 LTS (deliberately outdated)\\
Network Segment & 192.168.56.0/24 (isolated; no internet routing)\\
Open TCP Ports & 30 (discovered by Nmap)\\
Key Services & vsftpd 2.3.4, OpenSSH 4.7p1, Apache httpd 2.2.8, Samba smbd 3.X,
               MySQL 5.0.51a, distccd, UnrealIRCd, PostgreSQL, ProFTPD, Tomcat\\
Legal Status & Deliberately vulnerable VM -- fully legal to scan\\
\bottomrule
\end{tabular}\end{table}

%% =========================================================
\chapter{Software Requirement Analysis}
%% =========================================================

\section{Problem Definition}

Security professionals and students who need to assess a network face a choice between
expensive commercial tools and free tools that provide incomplete intelligence. When a
free tool reports ``Port 445, CVE-2017-0144, CVSS 9.3'', the analyst still has to
manually search databases to understand the real-world risk. During an active assessment
this manual research is time-consuming and error-prone. The problem addressed by this
project can be stated as follows:

\begin{quote}
Design and build a simple, reliable and maintainable tool that automatically scans
a target network, retrieves live CVE data for every discovered service, identifies
actively exploited vulnerabilities, correlates findings with documented real-world
attacks, and produces an immediately actionable prioritised HTML report -- without
any manual research by the analyst.
\end{quote}

\subsection{Limitations of the Existing Approaches}

\begin{itemize}[leftmargin=1.5cm]
\item \textbf{Cost}: Commercial tools such as Nessus (USD 3,000+/year) or Qualys
      are financially inaccessible to most students and small teams.
\item \textbf{No real-world context}: Free tools (Nmap, OpenVAS) report CVE IDs and
      CVSS scores but do not answer ``Is this CVE being exploited right now?'' or
      ``Has this CVE been used in a named attack?''.
\item \textbf{No incident attribution}: None of the common free tools link a finding
      to a threat actor, an incident name, or an estimated damage figure.
\item \textbf{Static databases}: Many offline tools use bundled CVE databases that
      are months out of date; this tool queries the live NVD API so its data is current.
\item \textbf{Heavy setup}: OpenVAS requires a dedicated server, database, and
      30-minute initialisation; this tool runs with two \texttt{pip install} commands.
\item \textbf{No prioritisation}: Existing free reports list all findings equally.
      This tool ranks by KEV status first, then CVSS score, so the most dangerous
      items appear at the top.
\end{itemize}

\subsection{Proposed Solution}

The proposed tool separates the VAPT workflow into four independent concerns --
\emph{scanning}, \emph{enrichment}, \emph{correlation}, and \emph{reporting} -- and
connects them through an automated pipeline. Each stage reads JSON input from disk,
adds value, and writes JSON output back to disk. Because the concerns are independent,
the analyst can re-run any single stage without repeating the others; for example, the
14-incident dataset can be expanded and the report regenerated without re-running the
38-minute NVD enrichment.

\section{Functional Requirements}

\begin{table}[H]\centering
\caption{Functional requirements}
\begin{tabular}{p{1.2cm} p{3.5cm} p{8cm}}
\toprule
\textbf{FR\#} & \textbf{Name} & \textbf{Description}\\
\midrule
FR-01 & Network Scan & Scan target IP; detect all open TCP ports; identify product, version, CPE.\\
FR-02 & CVE Lookup & Query NVD API per service using CPE search and keyword fallback.\\
FR-03 & CVSS Filtering & Discard CVEs with CVSS $<$ 4.0; retain the top 15 by score per port.\\
FR-04 & KEV Flagging & Cross-reference all CVEs with CISA KEV; set \texttt{known\_exploited} flag.\\
FR-05 & Incident Match & Match findings to real-world incidents by CVE ID or service name.\\
FR-06 & HTML Report & Generate a self-contained colour-coded HTML report sorted by severity.\\
FR-07 & Error Handling & Handle API timeouts with retry logic (3 attempts, exponential backoff).\\
FR-08 & JSON I/O & All inter-stage data stored as human-readable JSON files.\\
\bottomrule
\end{tabular}\end{table}

\section{Non-Functional Requirements}

\begin{itemize}[leftmargin=1.5cm]
\item \textbf{Performance}: Stages 3 and 4 (incident matching and report generation)
      must complete in under 5 seconds; Stage 1 (scan) depends on network speed.
\item \textbf{Modularity}: Each stage runs independently; a stage can be replaced
      without changing any other stage.
\item \textbf{Portability}: Runs on any Linux distribution with Python 3.11+ and Nmap.
\item \textbf{Reliability}: API failures handled gracefully; partial results saved if
      a run is interrupted.
\item \textbf{Security}: The tool never exploits vulnerabilities; it only discovers
      and classifies them. Users must have written authorisation to scan any target.
\item \textbf{Usability}: The HTML report must be viewable in any modern browser
      with no internet connection required after generation.
\end{itemize}

\section{Modules and Their Functionalities}

The system is divided into four pipeline modules plus a shared data layer.
Table~\ref{tab:modules} summarises them, and each is described in the subsections
that follow.

\begin{table}[H]\centering
\caption{Summary of modules}\label{tab:modules}
\begin{tabular}{p{0.7cm} p{3.2cm} p{9cm}}
\toprule
\textbf{No.} & \textbf{Module} & \textbf{Responsibility}\\
\midrule
M1 & Scanner & Runs Nmap; extracts open ports, services, versions, and CPE identifiers\\
M2 & CVE Enricher & Queries NVD API; filters and KEV-flags CVEs; version-cleans strings\\
M3 & Incident Matcher & Matches findings to curated real-world attacks by CVE or product name\\
M4 & Report Generator & Assembles self-contained HTML report; executive summary dashboard\\
\bottomrule
\end{tabular}\end{table}

\noindent\textbf{Principles used to divide the modules}

The four modules follow the same software engineering principles as any well-structured
pipeline:
\begin{itemize}[leftmargin=1.5cm]
\item \textbf{One job per module (high cohesion).} Each module does exactly one task.
      If a module were to handle both network scanning and CVE lookup, a failure in
      one part would invalidate the other.
\item \textbf{Loose coupling via JSON.} Modules do not call each other's functions.
      They communicate only through plain JSON files on disk, so any module can be
      swapped, upgraded or inspected without touching the others.
\item \textbf{Clear sequential order.} The pipeline always runs Stage 1 $\to$ 2 $\to$ 3
      $\to$ 4. The output of each stage is the input of the next, making the data flow
      explicit and easy to debug.
\end{itemize}

\subsection{Module 1: Scanner (\texttt{scanner.py})}
\textbf{Input:} Target IP address \quad \textbf{Output:} \texttt{scan\_findings.json}

Runs Nmap with arguments \texttt{-sV -T4 --open} to detect all open TCP ports with
service version information. Extracts port number, protocol, state, product name,
version string, and CPE identifier. Handles Nmap's CPE concatenation bug in which
two CPE strings for the same service are incorrectly joined without a separator
character, producing an unparseable string.

\subsection{Module 2: CVE Enricher (\texttt{enricher.py})}
\textbf{Input:} \texttt{scan\_findings.json} \quad \textbf{Output:} \texttt{scan\_findings\_enriched.json}

Implements a \textbf{two-strategy CVE lookup algorithm}. Strategy 1 submits the CPE
identifier to the NVD \texttt{virtualMatchString} API; if this returns zero results,
Strategy 2 constructs a keyword query from the cleaned product+version string.
Version cleaning removes OS-specific build suffixes (e.g.\
\texttt{5.0.51a-3ubuntu5} $\to$ \texttt{5.0.51a}) and skips generic CPE strings
such as \texttt{cpe:/o:linux:linux\_kernel} that would match thousands of irrelevant
records. All CVEs with CVSS $<$ 4.0 are discarded; the top 15 by CVSS are retained.
Every CVE identifier is then looked up in the CISA KEV set for $O(1)$ flagging.

\subsection{Module 3: Incident Matcher (\texttt{incident\_matcher.py})}
\textbf{Input:} \texttt{scan\_findings\_enriched.json} \textbf{Output:} \texttt{master\_report.json}

Loads a curated dataset of ten famous real-world cyberattacks stored in
\texttt{incident\_dataset.json}. For each enriched finding, it attempts a CVE-ID
match (primary) and a product-name match (fallback). When a match is found, the
incident record -- including threat actor, estimated impact, Metasploit module
reference, and step-by-step remediation -- is attached to the finding object.

\subsection{Module 4: Report Generator (\texttt{report\_generator.py})}
\textbf{Input:} \texttt{master\_report.json} \quad \textbf{Output:} \texttt{report.html}

Generates a fully self-contained HTML file embedding all CSS and JavaScript inline.
The report contains: a six-card executive summary (critical count, high count,
KEV count, incident count, total CVEs, total ports); a colour-coded findings table
sortable by port, severity, or CVE count; click-to-expand CVE detail rows; and
incident attribution cards with threat actor names and remediation guidance. No
external CDN, framework, or internet connection is required to view the report.

%% =========================================================
\chapter{Software Design}
%% =========================================================

This chapter presents the detailed design of the VAPT tool. It begins with the overall
pipeline architecture and the design solution for each of the three objectives, then
describes the system through a set of complementary diagrams: block diagram, flow
chart, UML class diagram, data flow diagrams, sequence diagram, use case diagram,
activity diagram, state diagram, communication diagram, deployment diagram, and the
content data model.

\section{System Architecture}

The tool follows a \textbf{sequential pipeline architecture}. Raw data enters at Stage 1
(Nmap scan output) and is progressively enriched at each subsequent stage until a
finished HTML report emerges at Stage 4. The stages share no in-memory state; they
communicate only through JSON files on disk. This design has three advantages: each
stage can be developed and tested in isolation; the full history of intermediate results
is preserved for inspection; and new stages (such as a planned attack-chain detector)
can be inserted without modifying existing ones.

Figure~\ref{fig:arch} shows the block diagram of the system.

\autoimg{system_architecture.jpg}{Block diagram of the VAPT pipeline}{fig:arch}{0.98}

\subsection{Post-Request versus Pre-computed Threat Intelligence}

There are two ways to deliver threat intelligence to an analyst. In a \emph{real-time}
approach, a server queries the latest data at the moment the analyst requests a report.
In a \emph{pre-computed} pipeline approach, all intelligence is gathered in one run and
stored as plain files. The VAPT tool uses the pipeline approach, and this choice shapes
the whole architecture.

A pipeline approach has clear benefits for a security assessment tool. All intermediate
data is visible and auditable -- the analyst can inspect \texttt{scan\_findings\_enriched.json}
to verify exactly which CVEs were retrieved. Any stage can be re-run in isolation if
a problem is found. The finished report is a single self-contained file that can be
e-mailed or archived. The only cost is that CVE data reflects the moment the scan
was run, not the current moment; this is acceptable because NVD data for a given
service version changes rarely.

\subsection{Stages of the Build Pipeline}

The four stages shown in Figure~\ref{fig:arch} work as follows:

\begin{enumerate}[leftmargin=1.5cm]
\item \textbf{Scan} -- Nmap is invoked programmatically. For each open port the product
      name, version, and CPE identifier are extracted. Output: \texttt{scan\_findings.json}.
\item \textbf{Enrich} -- For each finding, the NVD API is queried; CVEs are filtered
      and filtered; the CISA KEV catalog is cross-referenced.
      Output: \texttt{scan\_findings\_enriched.json}.
\item \textbf{Correlate} -- Each finding is matched against ten documented incidents.
      Output: \texttt{master\_report.json}.
\item \textbf{Report} -- The final JSON is formatted into a self-contained HTML report.
      Output: \texttt{report.html}.
\end{enumerate}

\subsection{Project Directory Structure}

A VAPT tool project has a fixed, predictable layout:

\begin{lstlisting}[caption={Directory structure of the VAPT tool},language=bash,
                   numbers=none]
vapt-tool/
|-- scanner.py           # Stage 1: Nmap scan and CPE extraction
|-- enricher.py          # Stage 2: NVD API + CISA KEV lookup
|-- incident_matcher.py  # Stage 3: Real-world incident correlation
|-- report_generator.py  # Stage 4: HTML report assembly
|-- incident_dataset.json # 10 curated real-world attack records
|-- scan_findings.json    # Stage 1 output (auto-generated)
|-- scan_findings_enriched.json  # Stage 2 output
|-- master_report.json   # Stage 3 output
`-- report.html          # Final deliverable
\end{lstlisting}

\section{Design Solution for the Objectives}

\subsection{Objective 1: Automated Scanning with Live Threat Intelligence}

The core of Stage 2 is the two-strategy CVE lookup algorithm, which is the key
technical contribution of this project. Standard CPE-based lookup fails for many
services on Metasploitable2 (most notably vsftpd 2.3.4), because Nmap's CPE string
does not exactly match the NVD CPE dictionary entry. The algorithm is:

\begin{enumerate}[leftmargin=1.5cm]
\item Attempt CPE-based query: \texttt{GET /cves/2.0?virtualMatchString=\{cpe\}}.
\item If result count is zero, or if the CPE is a generic OS CPE
      (\texttt{cpe:/o:linux:*}), skip to Step 3.
\item Clean the version string: remove OS build suffixes with a regular expression,
      retain only the upstream version number.
\item Attempt keyword query: \texttt{GET /cves/2.0?keywordsSearch=\{product version\}}.
\item Merge results, sort by CVSS score descending, discard CVSS $<$ 4.0,
      retain top 15.
\item For each retained CVE ID, perform $O(1)$ lookup in the KEV set.
\end{enumerate}

Listing~\ref{lst:enrich} shows the data structure produced for a single port.

\begin{lstlisting}[caption={scan\_findings\_enriched.json -- enriched port record},
                   label=lst:enrich]
{
    "port": "21", "product": "vsftpd", "version": "2.3.4",
    "severity": "CRITICAL",
    "known_exploited_count": 0,
    "cves": [
        {
            "id":              "CVE-2011-2523",
            "cvss":            9.8,
            "description":     "vsftpd 2.3.4 downloaded between Jun 30 ...",
            "known_exploited": false
        }
    ]
}
\end{lstlisting}

The configuration is minimal: the analyst sets the target IP, NVD API key, and
optionally the CVSS threshold and per-port CVE limit. These are defined as constants
at the top of \texttt{enricher.py} rather than in an external file, keeping the tool
simple.

\subsection{Objective 2: Real-World Incident Correlation Engine}

The incident dataset (\texttt{incident\_dataset.json}) contains ten records, one for
each documented attack. Each record contains:
\begin{itemize}[leftmargin=1.5cm]
\item \texttt{name}, \texttt{year} -- incident name and year.
\item \texttt{cve\_ids} -- list of CVE IDs associated with this incident.
\item \texttt{products} -- list of product name substrings for fallback matching.
\item \texttt{threat\_actor} -- name of the group or individual responsible.
\item \texttt{impact} -- one-sentence description of the real-world damage.
\item \texttt{msf\_module} -- Metasploit module name for reference.
\item \texttt{remediation} -- actionable fix step.
\end{itemize}

The matching algorithm is intentionally simple and transparent. It iterates over all
incident records for each finding and applies two rules, in order: (1) if any CVE ID
in the finding appears in the incident's \texttt{cve\_ids} list, the match is recorded
as \texttt{cve\_match}; (2) otherwise, if the finding's product name contains any
string in the incident's \texttt{products} list, the match is recorded as
\texttt{product\_match}. All matches for a port are collected; there is no limit.

\subsection{Objective 3: Prioritised HTML Report}

The report generator assembles a single HTML string using Python's string formatting.
No external template engine is used. The severity of each port is computed from its
CVE list: if any CVE has CVSS $\geq$ 9.0, the port is CRITICAL; if any has CVSS
$\geq$ 7.0, HIGH; if any has CVSS $\geq$ 4.0, MEDIUM; otherwise LOW. KEV-flagged
ports are always elevated to CRITICAL regardless of CVSS score. Ports are then sorted
by this severity (CRITICAL first), and each port block is rendered in the matching
colour.

Table~\ref{tab:layouts} shows the content types supported by the report.

\begin{table}[H]\centering
\caption{Report sections and their contents}\label{tab:layouts}
\begin{tabular}{p{4cm} p{9cm}}
\toprule
\textbf{Section} & \textbf{Contents}\\
\midrule
Executive Summary & Six stat cards: Critical count, High count, KEV count,
                    Incident matches, Total CVEs, Total ports\\
Findings Table & One row per port; colour-coded severity badge; click to expand\\
CVE Detail Panel & Expandable per-port CVE list with scores and descriptions\\
Incident Cards & Per-port incident narrative, threat actor, Metasploit reference\\
Remediation & Step-by-step fix for each matched incident\\
\bottomrule
\end{tabular}\end{table}

\subsection{Supporting Design: Version Cleaning}

A subtle but important design element in Stage 2 is version-string cleaning. Nmap
reports service versions as they appear in service banners, which often contain
distribution-specific suffixes: \texttt{OpenSSH 4.7p1 Debian 8ubuntu1},
\texttt{MySQL 5.0.51a-3ubuntu5}. These suffixes do not appear in NVD CPE strings
and cause keyword searches to fail. A regular expression strips everything from the
first space-preceded letter that follows the upstream version number, leaving only
the canonical version (\texttt{OpenSSH 4.7p1}, \texttt{MySQL 5.0.51a}).

\section{Flow Chart / Block Diagram}

The block diagram was presented in Figure~\ref{fig:arch}. Figure~\ref{fig:flowchart}
shows the flow chart of the two-strategy CVE lookup, the most critical algorithm in
the pipeline, including the decisions the enricher makes for CPE detection, generic
CPE skipping, and keyword fallback.

\autoimg{flowchart_cve_lookup.jpg}{Flow chart of the two-strategy CVE lookup algorithm}{fig:flowchart}{0.78}

\subsection{Symbols Used in the Flow Chart}

\begin{table}[H]\centering
\caption{Flow chart symbols}
\begin{tabular}{p{4cm} p{9cm}}
\toprule
\textbf{Symbol} & \textbf{Meaning}\\
\midrule
Rounded rectangle & Start or end of the process\\
Parallelogram & Input or output (reading JSON, writing JSON)\\
Rectangle & A processing step (querying API, filtering CVEs)\\
Diamond & A decision with two outcomes (Yes / No)\\
Arrow & Direction in which control moves to the next step\\
\bottomrule
\end{tabular}\end{table}

\subsection{Explanation of the Flow}

The enrichment flow begins by downloading the CISA KEV catalog once and loading it
into an in-memory set. For each of the 30 discovered ports, the CPE string is inspected:
if it is a generic OS-level CPE it is skipped immediately and a keyword query is used
instead. Otherwise, the CPE is submitted to the NVD API (Strategy 1). If the result
count is zero, Strategy 2 (keyword search) is used. The results from whichever
strategy succeeded are filtered (CVSS $\geq$ 4.0, top 15), and each retained CVE ID
is checked against the KEV set. The enriched port record is then appended to the
output list and the loop continues with the next port.

\section{UML Diagrams}

\subsection{Class Diagram}

Although the VAPT tool is written in a procedural Python style with one main function
per module, each module encapsulates data and behaviour and can be modelled as a
class. Figure~\ref{fig:class} shows the main classes, their key attributes and
operations, and their relationships.

\autoimg{system_architecture.jpg}{UML class diagram of the VAPT tool (module view)}{fig:class}{0.95}

\subsection{Description of Key Classes}

\begin{itemize}[leftmargin=1.5cm]
\item \textbf{Scanner} -- wraps \texttt{python-nmap}; exposes \texttt{scan(target)} and
      returns a list of \texttt{PortFinding} objects.
\item \textbf{Enricher} -- downloads KEV catalog at startup; exposes
      \texttt{enrich(findings)} which applies the two-strategy lookup and
      KEV-flagging to every finding.
\item \textbf{IncidentMatcher} -- loads \texttt{incident\_dataset.json}; exposes
      \texttt{match(findings)} which attaches zero or more \texttt{Incident}
      objects to each finding.
\item \textbf{ReportGenerator} -- exposes \texttt{generate(findings)} which produces
      the HTML string and writes it to \texttt{report.html}.
\item \textbf{PortFinding} -- the central data class: port, product, version, severity,
      CVE list, incident list.
\item \textbf{CVERecord} -- id, CVSS score, description, \texttt{known\_exploited} flag.
\item \textbf{Incident} -- name, year, threat actor, impact, MSF module, remediation.
\end{itemize}

\section{Data Flow Diagrams (DFDs)}

Data flow diagrams describe how data moves through the system independently of the
order in which operations are performed. External entities are drawn as rectangles,
processes as circles, and data stores as open-ended rectangles.

\subsection{Level 0 DFD}

\autoimg{dfd_level0.jpg}{Level 0 DFD -- context diagram}{fig:dfd0}{0.88}

The context-level diagram (Figure~\ref{fig:dfd0}) treats the whole VAPT tool as a
single process. The \emph{Security Analyst} supplies a target IP and receives a
prioritised HTML report. The \emph{Target Network} receives Nmap TCP probes and
returns service banners. \emph{NIST NVD} and \emph{CISA} are external data sources.

\subsection{Level 1 DFD}

The Level 1 diagram decomposes the system into its four main processes and shows
the JSON data stores that connect them (D1--D4).

\begin{table}[H]\centering
\caption{Level 1 DFD -- processes and data stores}
\begin{tabular}{p{1.4cm} p{3cm} p{4.3cm} p{4.5cm}}
\toprule
\textbf{Process} & \textbf{Name} & \textbf{Input} & \textbf{Output}\\
\midrule
P1.0 & Scan Target & Target IP (analyst) & D1: \texttt{scan\_findings.json}\\
P2.0 & Enrich CVEs & D1 + NVD API + CISA KEV & D2: \texttt{scan\_findings\_enriched.json}\\
P3.0 & Match Incidents & D2 + \texttt{incident\_dataset.json} & D3: \texttt{master\_report.json}\\
P4.0 & Generate Report & D3 & \texttt{report.html} (to analyst)\\
\bottomrule
\end{tabular}\end{table}

\subsection{Level 2 DFD: CVE Enrichment}

Process P2.0 is further decomposed to show how a single port finding becomes an
enriched record.

\begin{table}[H]\centering
\caption{Level 2 DFD -- P2.0 CVE enrichment sub-processes}
\begin{tabular}{p{1.4cm} p{3.5cm} p{4cm} p{4.3cm}}
\toprule
\textbf{Sub-proc.} & \textbf{Name} & \textbf{Input} & \textbf{Output}\\
\midrule
P2.1 & Load KEV & CISA KEV URL & KEV set (1808 IDs) in memory\\
P2.2 & CPE Lookup & CPE string + NVD API & Raw CVE list (Strategy 1)\\
P2.3 & Keyword Lookup & Product+version + NVD API & Raw CVE list (Strategy 2)\\
P2.4 & Filter and Flag & Raw CVE list + KEV set & Filtered CVE list with KEV flags\\
P2.5 & Save Enriched & Filtered CVE list & \texttt{scan\_findings\_enriched.json}\\
\bottomrule
\end{tabular}\end{table}

\section{Sequence Diagram}

Figure~\ref{fig:seq} shows the sequence of messages exchanged between the main
objects during the CVE Enrichment Phase (Stage 2), the most complex stage involving
external APIs. Time flows from top to bottom; solid arrows are calls and dashed arrows
are returns.

\autoimg{sequence_diagram.jpg}{Sequence diagram of the CVE enrichment phase}{fig:seq}{0.98}

A second important interaction is the incident matching phase, shown in the
communication diagram (Figure~\ref{fig:comm}).

\section{Use Case Diagram}

The primary actor is the \emph{Security Analyst}. External systems (NVD API, CISA)
are secondary actors. The \emph{Report Viewer} (browser) is a passive consumer.
Figure~\ref{fig:usecase} shows the use cases.

\autoimg{usecase_diagram.jpg}{Use case diagram of the VAPT tool}{fig:usecase}{0.88}

\begin{table}[H]\centering
\caption{Description of the main use cases}
\begin{tabular}{p{1.5cm} p{3.5cm} p{8cm}}
\toprule
\textbf{UC ID} & \textbf{Name} & \textbf{Description}\\
\midrule
UC1 & Scan Target & Analyst runs \texttt{scanner.py}; Nmap detects 30 open ports\\
UC2 & Lookup CVEs & \texttt{enricher.py} queries NVD API (secondary actor: NVD)\\
UC3 & Check KEV & \texttt{enricher.py} downloads and cross-references CISA KEV\\
UC4 & Match Incidents & \texttt{incident\_matcher.py} correlates findings to 10 incidents\\
UC5 & Generate Report & \texttt{report\_generator.py} produces \texttt{report.html}\\
UC6 & View Report & Analyst opens \texttt{report.html} in browser\\
\bottomrule
\end{tabular}\end{table}

\section{Activity Diagram}

Figure~\ref{fig:activity} shows the activity diagram for the full VAPT pipeline
execution, from analyst invocation to HTML report delivery. The fork bar after
the incident matching step indicates that severity computation and report assembly
run sequentially (they are not independent), while the parallel structure within
Stage 2 shows that CPE search and keyword fallback are alternative (not parallel)
paths chosen by a decision diamond.

\autoimg{activity_diagram.jpg}{Activity diagram of the full VAPT tool execution}{fig:activity}{0.72}

\subsection{Notation of the Activity Diagram}

An activity diagram is the UML diagram used to show the flow of work inside a process.
The solid black circle marks the start, and the circle with a ring marks the end.
Rounded rectangles are actions. A diamond is a decision. A thick bar is a fork
(one arrow in, several out) or a join (several in, one out).

\subsection{Explanation of the VAPT Execution Activity}

The activity starts when the analyst runs \texttt{scanner.py}. If the target is
unreachable, Nmap reports an error and the activity ends. Otherwise, 30 port findings
are saved. \texttt{enricher.py} downloads the KEV catalog once; for each port it
attempts CPE lookup (decision: results $>$ 0?); if not, it falls back to keyword
search. After filtering, each CVE is KEV-flagged in $O(1)$. After all 30 ports are
processed, \texttt{incident\_matcher.py} applies CVE-ID and product-name matching.
Finally, \texttt{report\_generator.py} computes severity, sorts findings, and writes
the HTML file.

\section{State Diagram}

The tool passes through six execution states. Figure~\ref{fig:state} shows the
state diagram. Any state can transition to ERROR on a fatal exception (network failure,
JSON parse error, file permission error); from ERROR the analyst can correct the problem
and re-run the affected stage.

\autoimg{state_diagram.jpg}{State diagram of the VAPT tool execution states}{fig:state}{0.88}

The life cycle of a single \texttt{PortFinding} object can also be described as a simple
state machine: it is created as \emph{Raw} (port and service data only), becomes
\emph{Enriched} when CVEs are added, becomes \emph{Correlated} when incidents are
attached, and is finally \emph{Rendered} when it appears in the HTML report.

\section{Communication Diagram}

Figure~\ref{fig:comm} shows the communication diagram, which emphasises the
links between objects rather than their timing. Numbers indicate the sequence of
messages during a complete pipeline run.

\autoimg{communication_diagram.jpg}{Communication diagram of the VAPT pipeline}{fig:comm}{0.98}

All four scripts communicate only through JSON files on disk (messages 1--3 above)
and through the external APIs (messages 4--7). No script imports or calls any function
from another script, achieving the maximum possible loose coupling.

\section{Deployment Diagram}

Figure~\ref{fig:deploy} shows the physical deployment of the VAPT tool. The tool runs
only on the analyst's workstation. The target VM is isolated on a host-only VirtualBox
network. The NVD and CISA APIs are reached over the public internet during Stage 2.
No application server or database exists at any point.

\autoimg{deployment_diagram.jpg}{Deployment diagram of the VAPT tool}{fig:deploy}{0.98}

\section{Database Design}

The VAPT tool deliberately does not use a database: all data is stored as plain JSON
files, which can be version-controlled with Git and inspected with any text editor.
Nevertheless, the in-memory data model used during pipeline execution is designed with
the same care as a database schema.

\subsection{E-R Diagram}

Figure~\ref{fig:er} shows the E-R diagram of the data model. A \texttt{ScanResult}
contains many \texttt{PortFinding} records. Each \texttt{PortFinding} has many
\texttt{CVERecord} entries (many-to-one) and may have many \texttt{Incident} records
(many-to-many, since one port may match multiple incidents and one incident may appear
on multiple ports).

\autoimg{er_diagram.jpg}{E-R diagram of the VAPT tool data model}{fig:er}{0.98}

\subsection{Description of Entities}

\begin{table}[H]\centering
\caption{Attributes of the main entities}
\begin{tabular}{p{3.2cm} p{3cm} p{2.5cm} p{4.5cm}}
\toprule
\textbf{Entity} & \textbf{Attribute} & \textbf{Type} & \textbf{Description}\\
\midrule
ScanResult & target & String & Target IP address\\
           & scan\_time & DateTime & When the scan was run\\
           & port\_count & Integer & Number of open ports found\\[4pt]
PortFinding & port & String & TCP port number (PK)\\
            & product & String & Service product name\\
            & version & String & Service version string\\
            & severity & Enum & CRITICAL/HIGH/MEDIUM/LOW\\
            & known\_exploited\_count & Integer & KEV-flagged CVEs for this port\\[4pt]
CVERecord & id & String & CVE identifier (PK)\\
          & cvss & Float & CVSS v3.1 base score\\
          & description & Text & NVD description\\
          & known\_exploited & Boolean & True if in CISA KEV\\[4pt]
Incident & name & String & Incident name (PK)\\
         & year & Integer & Year of the attack\\
         & threat\_actor & String & Responsible group\\
         & impact & Text & One-sentence damage description\\
         & msf\_module & String & Metasploit module reference\\
         & remediation & Text & Actionable fix step\\[4pt]
IncidentMatch & match\_method & Enum & cve\_match or product\_match\\
\bottomrule
\end{tabular}\end{table}

\section{User Interface Design of the HTML Report}

Although the VAPT tool is a command-line application, the HTML report it generates
must provide a clear and immediately actionable interface. The report is designed around
the following principles:

\begin{itemize}[leftmargin=1.5cm]
\item \textbf{Dashboard first}: six stat cards at the top give an instant overview
      (critical count, high count, KEV count, incident count, total CVEs, total ports).
\item \textbf{Colour-coded severity}: CRITICAL rows are red, HIGH orange, MEDIUM
      amber, LOW green -- matching the RAG (Red-Amber-Green) status colours used in
      professional security reporting.
\item \textbf{Progressive disclosure}: the findings table is collapsed by default;
      clicking a row expands the full CVE list, incident cards, and remediation steps.
\item \textbf{Self-contained}: all CSS and JavaScript is embedded inline; the file
      opens correctly with no internet connection.
\item \textbf{Accessibility}: semantic HTML (\texttt{table}, \texttt{thead}, \texttt{tbody});
      colour is never the sole means of conveying information (severity text labels are
      always present).
\end{itemize}

The wireframe below shows the structure of the HTML report's main sections:

\begin{browserbox}{localhost / report.html}
\small
\begin{tabular}{|c|c|c|c|c|c|}
\hline
\textbf{\textcolor{red}{6 Critical}} &
\textbf{\textcolor{orange!80!black}{8 High}} &
\textbf{\textcolor{critred}{6 KEV}} &
\textbf{14 Incidents} &
\textbf{259 CVEs} &
\textbf{30 Ports}\\
\hline
\end{tabular}

\vspace{4pt}
\begin{tabular}{llllr}
\textbf{Port} & \textbf{Service} & \textbf{Severity} & \textbf{KEV} & \textbf{CVEs}\\
\hline
21 & vsftpd 2.3.4 & \textcolor{red}{CRITICAL} & \textcolor{red}{$\bullet$} & 1\\
445 & Samba smbd & \textcolor{red}{CRITICAL} & \textcolor{red}{$\bullet$} & 15\\
80 & Apache httpd & \textcolor{red}{CRITICAL} & -- & 15\\
22 & OpenSSH 4.7p1 & \textcolor{orange!80!black}{HIGH} & -- & 12\\
$\ldots$ & & & &\\
\end{tabular}
\end{browserbox}

%% =========================================================
\chapter{Testing Module}
%% =========================================================

Testing is carried out continuously alongside development. Because the VAPT tool is
built as a pipeline of small scripts with clear JSON inputs and outputs, most behaviour
can be tested by feeding a stage a known JSON file and comparing its output with the
expected result. End-to-end tests run all four stages against Metasploitable2 and
inspect the final \texttt{report.html}.

\section{Testing Techniques}

\subsection{Unit Testing}

Each module is tested in isolation. Examples: the CPE-cleaning function removing
\texttt{-3ubuntu5} suffixes from version strings; the KEV-flagging returning
\texttt{True} for a known KEV entry and \texttt{False} for one that is not in the
catalog; the severity computation returning CRITICAL for CVSS 9.8; the slug function
in the report generator escaping HTML special characters in CVE descriptions.

\subsection{Integration Testing}

Integration tests verify that modules work correctly together. A fixture JSON file
(a small synthetic set of four port findings) is passed through Stages 2--4 and the
tests check that: CVE IDs are present, KEV flags are set correctly, incidents are
attached to the right ports, and the HTML output contains the expected severity badges.

\subsection{System Testing}

System tests exercise the complete tool end-to-end by running all four stages against
Metasploitable2 and checking that: the scan finds at least 20 open ports, the enriched
JSON contains at least 100 CVEs, at least one KEV flag is set, at least five incident
matches are found, and \texttt{report.html} is a valid HTML file of at least 50\,KB.

\subsection{Black-Box Testing}

Black-box test cases are designed from the functional requirements without reference
to the code. Equivalence partitioning and boundary value analysis are used for inputs
such as: target IP (valid, offline, unreachable), CVSS threshold (4.0 kept, 3.9 excluded),
CVE counts (0, 1, exactly 15, more than 15), and KEV lookup (ID present, ID absent).

\subsection{White-Box Testing}

White-box tests are written with knowledge of the code to cover every branch of the
two-strategy algorithm: CPE hit (Strategy 1 returns $>$0), CPE miss (Strategy 1 returns
0, Strategy 2 used), generic CPE detected (Strategy 2 used directly), API timeout
(retry logic exercised), and all three retries exhausted (graceful skip with warning).
Statement and branch coverage are measured with \texttt{coverage.py}, with a target
of 80\% for the enricher module.

\subsection{Regression Testing}

A golden-file test stores the expected structure of the enriched JSON and
\texttt{report.html} from a known scan of Metasploitable2. After every code change
the pipeline is re-run and the output is compared with the golden file; any unexpected
difference is reported.

\subsection{Negative Testing}

Negative tests verify correct error handling: unreachable target (Nmap timeout),
malformed JSON input (Stage 3 rejects it cleanly), NVD API key missing (clear error
message), and \texttt{scan\_findings.json} containing zero findings (empty report
generated without crash).

\subsection{Performance Testing}

The report generator is timed on inputs of different sizes (10, 30, 100 synthetic
findings) to verify that the non-functional requirement of under 5 seconds is met.
The enricher is timed per-port to estimate total runtime for different target sizes.

\subsection{Cross-Platform Testing}

The tool is run on Kali Linux and Ubuntu 22.04 to confirm correct path handling,
Nmap availability, and consistent JSON output between platforms.

\section{Test Cases}

Table~\ref{tab:tc} lists the test cases. Test cases marked \emph{Pending} relate to
features still under development at the time of this report.

\begin{longtable}{p{1cm} p{3.2cm} p{3.3cm} p{3.5cm} p{1.4cm}}
\caption{Test cases}\label{tab:tc}\\
\toprule
\textbf{ID} & \textbf{Description} & \textbf{Input} & \textbf{Expected Output} & \textbf{Status}\\
\midrule\endfirsthead
\multicolumn{5}{c}{\tablename\ \thetable\ (continued)}\\\toprule
\textbf{ID}&\textbf{Description}&\textbf{Input}&\textbf{Expected Output}&\textbf{Status}\\\midrule\endhead
\bottomrule\endlastfoot
TC-01 & Scanner: target online & Metasploitable2 IP & 30 open ports in JSON & Pass\\[3pt]
TC-02 & Scanner: target offline & Invalid IP & Error printed; no JSON & Pass\\[3pt]
TC-03 & Scanner: version detect & Port 21 & Product=vsftpd, Version=2.3.4 & Pass\\[3pt]
TC-04 & Scanner: CPE extraction & Port 21 & \texttt{cpe:/a:vsftpd:vsftpd:2.3.4} & Pass\\[3pt]
TC-05 & Enricher: CPE hit & \texttt{cpe:/a:isc:bind:9.4.2} & CVE list $\geq$1 from NVD & Pass\\[3pt]
TC-06 & Enricher: keyword fallback & 0 CPE results (vsftpd) & CVE-2011-2523, CVSS 9.8 & Pass\\[3pt]
TC-07 & Enricher: generic CPE skip & \texttt{cpe:/o:linux:*} & Keyword search used & Pass\\[3pt]
TC-08 & Enricher: CVSS filter & Results include CVSS 2.5 & All CVSS $<$4.0 removed & Pass\\[3pt]
TC-09 & Enricher: top-15 limit & 216 CVEs for Samba & Only 15 highest retained & Pass\\[3pt]
TC-10 & Enricher: KEV flag true & CVE-2010-2075 & known\_exploited = True & Pass\\[3pt]
TC-11 & Enricher: KEV flag false & CVE-2011-2523 & known\_exploited = False & Pass\\[3pt]
TC-12 & Enricher: version clean & OpenSSH 4.7p1 Debian 8ubuntu1 & keyword = ``OpenSSH 4.7p1'' & Pass\\[3pt]
TC-13 & Incident: CVE match & CVE-2011-2523 in findings & INC-001 on port 21 & Pass\\[3pt]
TC-14 & Incident: product match & Product = Apache httpd & Shellshock matched & Pass\\[3pt]
TC-15 & Incident: no match & Product = rpcbind & incidents = {[}{]} & Pass\\[3pt]
TC-16 & Report: HTML generated & \texttt{master\_report.json} & \texttt{report.html} $\approx$153\,KB & Pass\\[3pt]
TC-17 & Full pipeline end-to-end & All 4 stages on Metasploitable2 & 259 CVEs, 14 incidents & Pass\\[3pt]
TC-18 & Report: CRITICAL colour & Port with CVSS 9.8 & Row displayed in red & Pass\\[3pt]
TC-19 & Report: KEV elevation & KEV CVE with CVSS 5.0 & Severity = CRITICAL & Pass\\[3pt]
TC-20 & Enricher: API timeout & NVD API unreachable & Retry 3 times then skip & Pass\\[3pt]
TC-21 & Scanner: CPE concat fix & Two CPEs joined & Both CPEs parsed separately & Pass\\[3pt]
TC-22 & Report: self-contained & Open without internet & All styles/JS embedded & Pass\\[3pt]
TC-23 & Attack chain detection & ProFTPD + Apache present & CHAIN-001 ACTIVE & Pending\\[3pt]
TC-24 & Flask web interface & npm-equivalent dev server & Browser-based UI & Pending\\[3pt]
TC-25 & PDF export & Run report with PDF flag & \texttt{report.pdf} generated & Pending\\[3pt]
TC-26 & Build performance & 30-port Metasploitable2 & Full pipeline $<$45 min & Pass\\
\end{longtable}

%% =========================================================
\chapter{Performance of the Project Developed (So Far)}
%% =========================================================

This chapter summarises the progress achieved up to the mid-term evaluation, the
results measured so far, and the work that remains.

\section{Work Completed}

Development has followed the incremental plan described in the synopsis: the basic
scanner was completed first, followed by the two-strategy enricher, the incident
matcher, and the report generator. The following parts of the system are complete
and tested:

\begin{enumerate}[leftmargin=1.5cm]
\item \textbf{Requirement analysis and design} -- content types, CVE lookup algorithm,
      NVD API integration strategy, incident matching rules, and report structure
      finalised and documented in Chapter~4.
\item \textbf{Scanner module} -- Nmap invocation, XML parsing, CPE extraction, and
      CPE concatenation bug fix.
\item \textbf{CVE Enricher} -- two-strategy lookup, version cleaning, CVSS filtering,
      top-15 limiting, and CISA KEV cross-referencing with $O(1)$ set lookup.
\item \textbf{Incident dataset} -- ten documented real-world attacks curated with
      CVE IDs, product names, threat actors, impact narratives, Metasploit references,
      and remediation steps.
\item \textbf{Incident Matcher} -- CVE-ID primary matching and product-name fallback
      matching; multiple incidents per port supported.
\item \textbf{Report Generator} -- severity computation, KEV elevation logic, executive
      summary dashboard, colour-coded sortable findings table, expandable CVE detail
      panels, and incident attribution cards.
\item \textbf{End-to-end testing} -- full pipeline validated on Metasploitable2;
      22 of 26 test cases pass.
\end{enumerate}

\section{Module-wise Progress}

\begin{table}[H]\centering
\caption{Module-wise progress at mid-term}\label{tab:progress}
\begin{tabular}{p{0.7cm} p{3.5cm} p{2.5cm} p{2cm} p{4cm}}
\toprule
\textbf{No.} & \textbf{Module} & \textbf{Progress} & \textbf{Status} & \textbf{Notes}\\
\midrule
M1 & Scanner & 100\% & Complete & CPE concat bug fixed\\
M2 & CVE Enricher & 95\% & Complete & More retry logic planned\\
M3 & Incident Matcher & 90\% & Complete & Dataset to be expanded\\
M4 & Report Generator & 85\% & Complete & PDF export pending\\
M5 & Attack Chain Engine & 0\% & Pending & Post-midterm feature\\
M6 & Flask Web Interface & 0\% & Pending & Post-midterm feature\\
 -- & Documentation & 50\% & In progress & This report\\
\midrule
\multicolumn{3}{l}{\textbf{Overall}} & \multicolumn{2}{l}{$\approx$\textbf{80\%}}\\
\bottomrule
\end{tabular}\end{table}

\section{Results Obtained}

The pipeline has been used to run a complete assessment against Metasploitable2 --
a VM with 30 open ports spanning nine different vulnerable services. The measured
results are given in Table~\ref{tab:results}.

\begin{table}[H]\centering
\caption{Measured pipeline performance on Metasploitable2}\label{tab:results}
\begin{tabular}{lrr}
\toprule
\textbf{Metric} & \textbf{Value} & \textbf{Requirement}\\
\midrule
Open ports discovered & 30 & --\\
CVEs collected & 259 & --\\
Actively exploited CVEs (KEV) & 6 & --\\
Real-world incident matches & 14 (across 11 ports) & --\\
Stage 1 (Nmap scan) time & $\approx$4 min & --\\
Stage 2 (NVD enrichment) time & $\approx$38 min & --\\
Stage 3 (incident match) time & $<$1 s & $<$5 s\\
Stage 4 (report generation) time & $<$1 s & $<$5 s\\
Report file size & 153\,KB & Self-contained\\
Test cases passing & 22 / 26 & --\\
\bottomrule
\end{tabular}\end{table}

Stage 2 takes 38 minutes due to the NVD API rate limit of 50 requests per 30 seconds
when using a free API key (the limit without a key is only 5 requests per 30 seconds,
which would take $\approx$3 hours). The 38-minute runtime is a consequence of a
deliberate design choice to retrieve live, current CVE data rather than a cached
offline database.

\section{Challenges Faced}

\begin{itemize}[leftmargin=1.5cm]
\item \textbf{NVD API rate limiting}: handled with a \texttt{time.sleep()} call after
      every batch of 45 requests, plus exponential backoff on HTTP 403 responses.
\item \textbf{CPE concatenation bug in Nmap}: two CPE strings are sometimes joined
      without a separator, producing \texttt{cpe:/a:apache:http\_server:2.2.8cpe:/o:linux:*}.
      A regular expression splits these on the \texttt{cpe:} boundary.
\item \textbf{Version strings with distribution suffixes}: \texttt{OpenSSH 4.7p1 Debian
      8ubuntu1} failed keyword searches. Version cleaning solved this.
\item \textbf{Generic CPE strings}: \texttt{cpe:/o:linux:linux\_kernel} matches
      thousands of irrelevant CVEs. A whitelist of generic prefixes triggers the
      keyword fallback instead.
\item \textbf{Incident matching false positives}: product-name matching on common
      words (``Linux'', ``Apache'') initially generated spurious matches; the matching
      was tightened to require the full product name as a substring.
\end{itemize}

\section{Remaining Work}

\begin{table}[H]\centering
\caption{Plan for the remaining work}
\begin{tabular}{p{6cm} p{7cm}}
\toprule
\textbf{Task} & \textbf{Planned period}\\
\midrule
Attack chain detection engine (5 rules) & December 2026, weeks 1--2\\
Expand incident dataset to 50+ attacks & December 2026, weeks 2--3\\
Flask web interface for browser-based scan launch & December 2026, week 4\\
PDF report export (ReportLab) & January 2027, week 1\\
Scheduled scanning with email alerts & January 2027, weeks 2--3\\
Complete test suite and coverage report & January 2027, week 4\\
Final documentation and deployment guide & February 2027, week 1\\
\bottomrule
\end{tabular}\end{table}

%% =========================================================
\chapter{Output Screens}
%% =========================================================

This chapter presents the user interfaces of the VAPT tool: the command-line
terminal output produced by each stage, and the HTML threat intelligence report
viewed in a browser. All terminal screens use a dark background with light text,
consistent with the standard Kali Linux terminal appearance. The HTML report uses
a colour-coded design where severity is signalled by both colour and text label.

\section{Terminal Output Screens}

The analyst works with the VAPT tool entirely through a terminal. The four screens
below show the output of each stage as it appears on a Kali Linux system running
against Metasploitable2.

\begin{termbox}{VAPT Tool -- Stage 1: Scanner}
\~{}/vapt-tool \$ python scanner.py 192.168.56.101\\
==========================================================\\
~~VAPT Tool v1.0 -- Stage 1: Network Scanner\\
==========================================================\\
{[}Scanner{]} Target~~~~~~: 192.168.56.101\\
{[}Scanner{]} Arguments~~: -sV -T4 --open\\
{[}Scanner{]} Starting scan... (this may take 2-10 minutes)\\
\\
{[}Scanner{]} Scan complete!\\
{[}Scanner{]} Open ports found : 30\\
{[}Scanner{]} Scan time~~~~~~~~: 247.42 s\\
\\
PORT~~~STATE~~PRODUCT~~~~~~~~~~~~~VERSION~~~~~~~~~CPE\\
------~------~--------------------~----------------~----------\\
21~~~~~open~~~vsftpd~~~~~~~~~~~~~~~2.3.4~~~~~~~~~~~~cpe:/a:vs..\\
22~~~~~open~~~OpenSSH~~~~~~~~~~~~~~~4.7p1 Debian~~~~cpe:/o:li..\\
80~~~~~open~~~Apache httpd~~~~~~~~~~2.2.8~~~~~~~~~~~~cpe:/a:ap..\\
139~~~~open~~~Samba smbd~~~~~~~~~~~~~3.X - 4.X~~~~~~~cpe:/a:sa..\\
445~~~~open~~~Samba smbd~~~~~~~~~~~~~3.X - 4.X~~~~~~~cpe:/a:sa..\\
3306~~~open~~~MySQL~~~~~~~~~~~~~~~~~~~5.0.51a~~~~~~~~~cpe:/a:my..\\
~~~~~...~(24 more ports)...\\
\\
{[}Scanner{]} Saved 30 findings to scan\_findings.json\\
{[}Scanner{]} Next step: python enricher.py
\end{termbox}

\begin{termbox}{VAPT Tool -- Stage 2: CVE Enricher}
\~{}/vapt-tool \$ python enricher.py\\
==========================================================\\
~~VAPT Tool v1.0 -- Stage 2: CVE Enricher\\
==========================================================\\
{[}KEV{]} Loaded 1808 known-exploited CVE IDs from CISA\\
\\
{[}1/30{]}~~Port 21~~--~~vsftpd 2.3.4\\
~~{[}Strategy 1{]} CPE: cpe:/a:vsftpd:vsftpd:2.3.4\\
~~{[}Strategy 1{]} Raw results: 0 --$>$ keyword fallback\\
~~{[}Keyword{]}~~~~Searching: 'vsftpd 2.3.4'\\
~~{[}Strategy 2{]} Raw results: 1\\
~~{[}Strategy 2{]} After filter (CVSS$>$=4.0, top 15): 1\\
~~{[}KEV{]}~~~~~~~~Port 21: 0 CVE(s) on CISA KEV\\
\\
{[}8/30{]}~~Port 139~~--~~Samba smbd 3.X - 4.X\\
~~{[}CPE{]}~~~~~~~~Generic CPE detected --$>$ keyword search\\
~~{[}Keyword{]}~~~~Searching: 'Samba 3.X'\\
~~{[}Strategy 2{]} Raw results: 15 (top 15 kept)\\
~~{[}KEV{]}~~~~~~~~Port 139: 1 CVE(s) on CISA KEV -- ACTIVELY EXPLOITED\\
\\
{[}Enricher{]} Completed: 30 ports, 259 CVEs, 6 on CISA KEV\\
{[}Enricher{]} Saved: scan\_findings\_enriched.json (141 KB)\\
{[}Enricher{]} Next step: python incident\_matcher.py
\end{termbox}

\begin{termbox}{VAPT Tool -- Stage 3: Incident Matcher}
\~{}/vapt-tool \$ python incident\_matcher.py\\
==========================================================\\
~~VAPT Tool v1.0 -- Stage 3: Incident Matcher\\
==========================================================\\
{[}Incidents{]} Loaded 10 real-world incidents from dataset\\
\\
~~Port 21~~(vsftpd 2.3.4):~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\\
~~~~INCIDENT MATCH {[}cve\_id{]}: vsftpd 2.3.4 Backdoor (2011)\\
~~~~Threat Actor: Anonymous / Script Kiddies\\
\\
~~Port 80~~(Apache httpd 2.2.8):~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\\
~~~~INCIDENT MATCH {[}product{]}: Shellshock -- Apache CGI RCE (2014)\\
~~~~Threat Actor: State-sponsored APT groups\\
\\
~~Port 139 (Samba smbd 3.X):~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\\
~~~~INCIDENT MATCH {[}product{]}: WannaCry Ransomware (2017)\\
~~~~INCIDENT MATCH {[}product{]}: Samba usermap\_script RCE (2007)\\
\\
FINDINGS WITH INCIDENT MATCHES: 11 ports, 14 total matches\\
Saved: master\_report.json (165 KB)
\end{termbox}

\begin{termbox}{VAPT Tool -- Stage 4: Report Generator}
\~{}/vapt-tool \$ python report\_generator.py\\
==========================================================\\
~~VAPT Tool v1.0 -- Stage 4: Report Generator\\
==========================================================\\
{[}Report{]} Reading: master\_report.json\\
{[}Report{]} Findings~~: 30 ports\\
{[}Report{]} CVEs~~~~~~: 259 total\\
{[}Report{]} KEV flags~: 6 actively exploited CVEs\\
{[}Report{]} Incidents~: 14 real-world matches across 11 ports\\
\\
{[}Report{]} Building HTML report...\\
{[}Report{]} Wrote: report.html (153 KB)\\
{[}Report{]} Open in browser: firefox report.html\\
\\
==========================================================\\
~~VAPT SCAN COMPLETE -- Open report.html to view results\\
==========================================================
\end{termbox}

Figure~\ref{fig:output} shows the actual HTML report as displayed in a browser.

\autoimg{output_report_screen.jpg}{HTML threat intelligence report opened in browser}{fig:output}{0.98}

\section{Output Screens -- HTML Report}

The HTML report is the primary deliverable. The following browser wireframes show
the key sections of the report as the analyst sees them.

\begin{browserbox}{file:///vapt-tool/report.html -- Executive Summary}
\small
\textbf{VAPT Tool -- Threat Intelligence Report}\\
Target: 192.168.56.101 \hfill Scan: Sat 28 Nov 2026, 16:40

\vspace{4pt}
\begin{tabular}{|p{2cm}|p{2cm}|p{2cm}|p{2cm}|p{2cm}|p{2cm}|}
\hline
\centering\textcolor{red}{\textbf{6}}\newline\tiny CRITICAL &
\centering\textcolor{orange!80!black}{\textbf{8}}\newline\tiny HIGH &
\centering\textcolor{critred}{\textbf{6}}\newline\tiny KEV &
\centering\textbf{14}\newline\tiny INCIDENTS &
\centering\textbf{259}\newline\tiny TOTAL CVEs &
\centering\textbf{30}\newline\tiny OPEN PORTS\\
\hline
\end{tabular}
\end{browserbox}

\begin{browserbox}{file:///vapt-tool/report.html -- Findings Table}
\small
\textbf{Vulnerability Findings} (sorted by severity)

\vspace{4pt}
\begin{tabular}{llllr}
\textbf{Port} & \textbf{Service} & \textbf{Version} & \textbf{Severity} & \textbf{CVEs}\\
\hline
21/tcp & vsftpd & 2.3.4 & \colorbox{red!20}{\textcolor{red}{\footnotesize CRITICAL}} & 1\\
\multicolumn{5}{l}{\quad\small CVE-2011-2523 (CVSS 9.8) | Incident: vsftpd 2.3.4 Backdoor (2011) | Threat Actor: Anonymous}\\
445/tcp & Samba smbd & 3.X--4.X & \colorbox{red!20}{\textcolor{red}{\footnotesize CRITICAL}} & 15\\
80/tcp & Apache httpd & 2.2.8 & \colorbox{red!20}{\textcolor{red}{\footnotesize CRITICAL}} & 15\\
22/tcp & OpenSSH & 4.7p1 & \colorbox{orange!20}{\textcolor{orange!80!black}{\footnotesize HIGH}} & 12\\
3306/tcp & MySQL & 5.0.51a & \colorbox{orange!20}{\textcolor{orange!80!black}{\footnotesize HIGH}} & 8\\
$\ldots$ & & & & \\
\end{tabular}
\end{browserbox}

\begin{browserbox}{file:///vapt-tool/report.html -- Incident Detail (Port 445)}
\small
\textbf{\textcolor{red}{$\blacksquare$} Port 445 -- Samba smbd 3.X (CRITICAL, 1 KEV CVE)}

\textbf{Incident: WannaCry Ransomware (2017)}\\
Threat Actor: Lazarus Group (North Korea)\\
CVE: CVE-2017-0144 (CVSS 9.3) -- \textcolor{critred}{Actively Exploited (CISA KEV)}\\
Impact: 200,000+ machines in 150 countries; NHS UK hospitals shut down; USD 4B damage.\\
Metasploit: \texttt{exploit/windows/smb/ms17\_010\_eternalblue}\\
\textbf{Remediation:} Disable SMBv1; apply MS17-010 patch immediately.

\vspace{4pt}
\textbf{Incident: Samba usermap\_script RCE (2007)}\\
Threat Actor: Unknown (widely exploited by script kiddies)\\
CVE: CVE-2007-2447 (CVSS 9.3)\\
Metasploit: \texttt{exploit/multi/samba/usermap\_script}\\
\textbf{Remediation:} Upgrade Samba to version 3.0.26 or later.
\end{browserbox}

The figures in Section~\ref{sec:uscreens} show the actual generated output as
photographed from the browser.

\subsection{Output Screens -- Generated HTML Report}\label{sec:uscreens}

Figure~\ref{fig:output} in Section 7.1 shows the complete report as it appears in
Firefox on Kali Linux. The six-card executive summary at the top provides an
at-a-glance risk assessment. Below it, the colour-coded findings table allows the
analyst to immediately identify the highest-priority items. Clicking any row expands
the full CVE detail panel, incident attribution cards, and step-by-step remediation
guidance.

%% =========================================================
\chapter{References}
%% =========================================================

\begin{enumerate}[leftmargin=1.5cm,label={[\arabic*]}]

\item National Institute of Standards and Technology (NIST) -- National Vulnerability
      Database (NVD) API 2.0 Documentation.\\
      \url{https://nvd.nist.gov/developers/vulnerabilities}

\item Cybersecurity and Infrastructure Security Agency (CISA) -- Known Exploited
      Vulnerabilities (KEV) Catalog.\\
      \url{https://www.cisa.gov/known-exploited-vulnerabilities-catalog}

\item Gordon Lyon, \emph{Nmap Network Scanning}, Nmap Project, 2009.
      ISBN: 978-0-9799587-1-7.\\
      \url{https://nmap.org/book/man.html}

\item python-nmap Library Documentation -- Alexandre Norman.\\
      \url{https://pypi.org/project/python-nmap/}

\item Requests: HTTP for Humans -- Kenneth Reitz.\\
      \url{https://docs.python-requests.org/en/latest/}

\item CVE-2011-2523 -- vsftpd 2.3.4 Backdoor Vulnerability, Red Hat Security.\\
      \url{https://access.redhat.com/security/cve/cve-2011-2523}

\item CVE-2017-0144 -- EternalBlue / SMBv1 Remote Code Execution, Microsoft
      Security Bulletin MS17-010, 2017.

\item CVE-2014-6271 -- GNU Bash Remote Code Execution (Shellshock), NIST NVD,
      2014.\\
      \url{https://nvd.nist.gov/vuln/detail/CVE-2014-6271}

\item CVE-2010-2075 -- UnrealIRCd 3.2.8.1 Supply Chain Backdoor, NIST NVD, 2010.\\
      \url{https://nvd.nist.gov/vuln/detail/CVE-2010-2075}

\item CVE-2020-1938 -- Apache Tomcat AJP Ghostcat, NIST NVD, 2020.\\
      \url{https://nvd.nist.gov/vuln/detail/CVE-2020-1938}

\item Rapid7 / Metasploit Project -- Metasploitable2 Exploitability Guide.\\
      \url{https://docs.rapid7.com/metasploit/metasploitable-2/}

\item CISA -- ``2022 Top Routinely Exploited Vulnerabilities'',
      Joint Advisory AA22-279A, 2022.

\item Common Vulnerability Scoring System (CVSS) v3.1 Specification -- FIRST.org.\\
      \url{https://www.first.org/cvss/specification-document}

\item I. Sommerville, \emph{Software Engineering}, 10th ed., Pearson, 2016.

\item M. Fowler, \emph{UML Distilled: A Brief Guide to the Standard Object Modeling
      Language}, 3rd ed., Addison-Wesley, 2003.

\end{enumerate}

\end{document}
"""

with open("/home/kali/Desktop/mytools/project/midterm_report_v3.tex", "w") as f:
    f.write(content)
print(f"Written: {len(content.splitlines())} lines")
