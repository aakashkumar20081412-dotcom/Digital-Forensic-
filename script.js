(() => {
  "use strict";

  const canvas = document.getElementById("gameCanvas");
  const ctx = canvas.getContext("2d");

  const W = 1200;
  const H = 720;

  // Color palette (high-contrast cyber-forensics)
  const C = {
    bg: "#050811",
    panel: "#0b1322",
    panelAlt: "#101c33",
    border: "#274973",
    cyan: "#00f7ff",
    green: "#00ff9d",
    amber: "#ffc800",
    red: "#ff2e63",
    text: "#eef8ff",
    muted: "#8fb3d4",
    dark: "#03050a"
  };

  // --- Web Audio Synthesizer & Ambient Music (zero external assets) ---
  let audioCtx = null;
  let musicGain = null;
  let musicOsc = null;

  const SETTINGS_KEY = "g0466_forensics_settings";
  function loadSettings() {
    try {
      const raw = localStorage.getItem(SETTINGS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (_) {}
    return { soundEnabled: true, musicEnabled: true, scanlinesEnabled: true };
  }

  const savedSettings = loadSettings();
  let soundEnabled = savedSettings.soundEnabled !== false;
  let musicEnabled = savedSettings.musicEnabled !== false;

  function saveSettings() {
    try {
      localStorage.setItem(
        SETTINGS_KEY,
        JSON.stringify({
          soundEnabled,
          musicEnabled,
          scanlinesEnabled: state.scanlinesEnabled
        })
      );
    } catch (_) {}
  }

  function ensureAudioCtx() {
    if (!audioCtx) {
      audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    if (audioCtx.state === "suspended") audioCtx.resume();
  }

  function updateMusic() {
    try {
      if (!musicEnabled) {
        if (musicOsc) {
          musicOsc.stop();
          musicOsc.disconnect();
          musicOsc = null;
        }
        return;
      }
      ensureAudioCtx();
      if (!musicOsc) {
        musicOsc = audioCtx.createOscillator();
        musicGain = audioCtx.createGain();
        musicOsc.type = "sine";
        musicOsc.frequency.setValueAtTime(65.41, audioCtx.currentTime); // Deep C2 cyber hum
        musicGain.gain.setValueAtTime(0.02, audioCtx.currentTime);
        musicOsc.connect(musicGain);
        musicGain.connect(audioCtx.destination);
        musicOsc.start();
      }
    } catch (_) {}
  }

  function playTone(freq, duration = 0.08, type = "sine", vol = 0.06) {
    if (!soundEnabled) return;
    try {
      ensureAudioCtx();
      if (musicEnabled && !musicOsc) updateMusic();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
      gain.gain.setValueAtTime(vol, audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + duration);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + duration);
    } catch (_) {
      // Ignore audio errors if blocked
    }
  }

  const sfx = {
    click: () => playTone(520, 0.05, "triangle", 0.05),
    clue: () => {
      playTone(660, 0.08, "sine", 0.07);
      setTimeout(() => playTone(880, 0.12, "sine", 0.07), 70);
    },
    error: () => playTone(180, 0.16, "sawtooth", 0.06),
    win: () => {
      [523, 659, 784, 1046].forEach((f, i) => {
        setTimeout(() => playTone(f, 0.14, "triangle", 0.07), i * 90);
      });
    }
  };

  // --- Case Data ---
  const CASES = [
    {
      id: 1,
      title: "LEVEL 1: FORENSIC TRAINING",
      brief:
        "Beginner training: Learn to inspect logs, carve hex headers, and verify hashes with unlimited time. Trace how blueprints were leaked from Workstation-04.",
      timeLimit: 0,
      isTraining: true,
      nodes: [
        {
          id: "auth",
          label: "AUTH_LOGS.evtx",
          type: "LOGS",
          desc: "Windows Security Event Log",
          lines: [
            { text: "01:58:12  INFO   User 'm.vance' logged in via Console", suspicious: false },
            { text: "02:03:44  WARN   Failed RDP login from 10.0.4.19 (admin)", suspicious: false },
            { text: "02:11:09  ALERT  USB Mass Storage mounted: VID_0781 PID_5583", suspicious: true, clueId: "c_usb", clueLabel: "USB Mounted @ 02:11 (m.vance)" },
            { text: "02:14:30  INFO   Process 'robocopy.exe' exited with code 0", suspicious: false },
            { text: "02:15:02  INFO   User 'm.vance' logged off", suspicious: false }
          ]
        },
        {
          id: "hex",
          label: "UNALLOCATED.bin",
          type: "HEX",
          desc: "Deleted sectors from D:\\Temp",
          magicLabel: "PDF Header (25 50 44 46)",
          clueId: "c_pdf",
          clueLabel: "Carved File: blueprint_v9.pdf",
          rows: [
            { offset: "0x0040", bytes: "00 1A 4F 9C 88 21 00 00", ascii: "..O..!..", target: false },
            { offset: "0x0048", bytes: "25 50 44 46 2D 31 2E 37", ascii: "%PDF-1.7", target: true },
            { offset: "0x0050", bytes: "62 6C 75 65 70 72 69 6E", ascii: "blueprin", target: false },
            { offset: "0x0058", bytes: "74 5F 76 39 2E 70 64 66", ascii: "t_v9.pdf", target: false }
          ]
        },
        {
          id: "hash",
          label: "HASH_MANIFEST.sha",
          type: "HASH",
          desc: "System binary integrity check",
          entries: [
            { file: "kernel32.dll", expected: "a94a8fe5ccb19ba6", actual: "a94a8fe5ccb19ba6", mismatch: false },
            { file: "svchost.exe", expected: "7c4a8d09ca3762af", actual: "7c4a8d09ca3762af", mismatch: false },
            { file: "usb_sync.exe", expected: "3f786850e387550f", actual: "deadbeef991024aa", mismatch: true, clueId: "c_hash", clueLabel: "Tampered Binary: usb_sync.exe" }
          ]
        }
      ],
      questions: [
        {
          q: "Which user account was active during the 02:11 UTC USB mount?",
          options: ["admin", "m.vance", "system_svc"],
          answer: 1
        },
        {
          q: "What file type was carved from UNALLOCATED.bin?",
          options: ["ZIP Archive", "JPEG Image", "PDF Document"],
          answer: 2
        },
        {
          q: "Which binary failed the SHA integrity check?",
          options: ["usb_sync.exe", "svchost.exe", "kernel32.dll"],
          answer: 0
        },
        {
          q: "Identify the complete intrusion & exfiltration path:",
          options: [
            "RDP Brute Force -> svchost.exe -> kernel32.dll",
            "USB Mount (m.vance) -> usb_sync.exe -> blueprint_v9.pdf",
            "Phishing Email -> robocopy.exe -> 10.0.4.19"
          ],
          answer: 1
        }
      ]
    },
    {
      id: 2,
      title: "LEVEL 2: INTRUSION INVESTIGATION",
      brief:
        "Finance-PC09 was compromised at 14:40 UTC. Beat the 90s timer, avoid the moving anti-forensics blocker, and link clues in exact attack order.",
      timeLimit: 90,
      isTraining: false,
      expectedPath: ["c_zip", "c_ransom", "c_c2"],
      nodes: [
        {
          id: "pcap",
          label: "TRAFFIC_DUMP.pcap",
          type: "LOGS",
          desc: "Outbound firewall & DNS capture",
          lines: [
            { text: "14:35:01  DNS    Query: updates.microsoft.com -> 13.107.4.50", suspicious: false },
            { text: "14:36:18  TCP    10.0.9.42:51204 -> 185.220.101.42:4444 [SYN]", suspicious: true, clueId: "c_c2", clueLabel: "C2 Beacon: 185.220.101.42:4444" },
            { text: "14:37:00  HTTP   GET /styles/main.css -> 200 OK", suspicious: false },
            { text: "14:38:45  SMB    10.0.9.42 -> 10.0.9.10 (Normal Share)", suspicious: false }
          ]
        },
        {
          id: "hex2",
          label: "MAIL_ATTACH.raw",
          type: "HEX",
          desc: "Quarantined email attachment bytes",
          magicLabel: "ZIP / Macro Payload (50 4B 03 04)",
          clueId: "c_zip",
          clueLabel: "Carved Payload: invoice_macro.zip",
          rows: [
            { offset: "0x0000", bytes: "4D 5A 90 00 03 00 00 00", ascii: "MZ......", target: false },
            { offset: "0x0008", bytes: "50 4B 03 04 14 00 00 00", ascii: "PK......", target: true },
            { offset: "0x0010", bytes: "69 6E 76 6F 69 63 65 2E", ascii: "invoice.", target: false },
            { offset: "0x0018", bytes: "7A 69 70 00 00 00 00 00", ascii: "zip.....", target: false }
          ]
        },
        {
          id: "hash2",
          label: "PROC_HASHES.sha",
          type: "HASH",
          desc: "Running process memory hashes",
          entries: [
            { file: "explorer.exe", expected: "5d41402abc4b2a76", actual: "5d41402abc4b2a76", mismatch: false },
            { file: "crypt_lock.exe", expected: "0000000000000000", actual: "e99a18c428cb38d5", mismatch: true, clueId: "c_ransom", clueLabel: "Unknown Binary: crypt_lock.exe" },
            { file: "chrome.exe", expected: "098f6bcd4621d373", actual: "098f6bcd4621d373", mismatch: false }
          ]
        }
      ],
      questions: [
        {
          q: "What is the external C2 IP address contacted on port 4444?",
          options: ["13.107.4.50", "185.220.101.42", "10.0.9.10"],
          answer: 1
        },
        {
          q: "What magic header was carved from MAIL_ATTACH.raw?",
          options: ["50 4B 03 04 (ZIP)", "25 50 44 46 (PDF)", "FF D8 FF (JPG)"],
          answer: 0
        },
        {
          q: "Which unknown executable was flagged in PROC_HASHES.sha?",
          options: ["explorer.exe", "chrome.exe", "crypt_lock.exe"],
          answer: 2
        },
        {
          q: "Identify the complete intrusion & C2 path:",
          options: [
            "invoice_macro.zip -> crypt_lock.exe -> 185.220.101.42:4444",
            "updates.microsoft.com -> explorer.exe -> 10.0.9.10",
            "SMB Share -> chrome.exe -> 13.107.4.50"
          ],
          answer: 0
        }
      ]
    }
  ];

  // --- Game State ---
  const state = {
    screen: "TITLE", // TITLE | CASES | INSTRUCTIONS | SETTINGS | PLAY | REPORT | RESULT
    caseIdx: 0,
    selectedNodeIdx: 0,
    timeLeft: 180,
    integrity: 100,
    score: 0,
    clues: [], // { id, label }
    connectedPath: [], // ordered clue ids
    selectedClue: null,
    reportAnswers: [],
    currentQuestion: 0,
    toast: { text: "", color: C.cyan, timer: 0 },
    failReason: "",
    hoverId: null,
    buttons: [],
    scanY: 0,
    scanlinesEnabled: savedSettings.scanlinesEnabled !== false,
    blockerY: 160,
    blockerDir: 1,
    paused: false,
    transitionAlpha: 0
  };

  function setScreen(next) {
    state.screen = next;
    state.transitionAlpha = 0.65;
  }

  function currentCase() {
    return CASES[state.caseIdx];
  }

  function showToast(text, color = C.cyan) {
    state.toast = { text, color, timer: 2.4 };
  }

  function addClue(id, label) {
    if (state.clues.some((c) => c.id === id)) {
      showToast("Clue already logged in Evidence Locker.", C.amber);
      return;
    }
    state.clues.push({ id, label });
    state.score += 250;
    sfx.clue();
    showToast(`EVIDENCE LOGGED: ${label}`, C.green);
  }

  function startCase(idx) {
    state.caseIdx = idx;
    const c = currentCase();
    setScreen("PLAY");
    state.selectedNodeIdx = 0;
    state.timeLeft = c.timeLimit;
    state.integrity = 100;
    state.score = 0;
    state.clues = [];
    state.connectedPath = [];
    state.selectedClue = null;
    state.reportAnswers = [];
    state.failReason = "";
    state.paused = false;
    state.currentQuestion = 0;
    showToast(`Loaded ${c.title}`, C.cyan);
    sfx.click();
  }

  // --- UI Hitbox Registry ---
  function registerBtn(id, x, y, w, h, onClick) {
    state.buttons.push({ id, x, y, w, h, onClick });
  }

  function getCanvasPos(e) {
    const rect = canvas.getBoundingClientRect();
    const scaleX = W / rect.width;
    const scaleY = H / rect.height;
    return {
      x: (e.clientX - rect.left) * scaleX,
      y: (e.clientY - rect.top) * scaleY
    };
  }

  canvas.addEventListener("mousemove", (e) => {
    const pos = getCanvasPos(e);
    let found = null;
    for (let i = state.buttons.length - 1; i >= 0; i--) {
      const b = state.buttons[i];
      if (pos.x >= b.x && pos.x <= b.x + b.w && pos.y >= b.y && pos.y <= b.y + b.h) {
        found = b.id;
        break;
      }
    }
    state.hoverId = found;
    canvas.style.cursor = found ? "pointer" : "crosshair";
  });

  canvas.addEventListener("click", (e) => {
    const pos = getCanvasPos(e);
    for (let i = state.buttons.length - 1; i >= 0; i--) {
      const b = state.buttons[i];
      if (pos.x >= b.x && pos.x <= b.x + b.w && pos.y >= b.y && pos.y <= b.y + b.h) {
        b.onClick();
        return;
      }
    }
  });

  // --- Drawing Helpers ---
  function drawPanel(x, y, w, h, title = "", borderColor = C.border) {
    ctx.fillStyle = C.panel;
    ctx.fillRect(x, y, w, h);
    ctx.strokeStyle = borderColor;
    ctx.lineWidth = 1.5;
    ctx.strokeRect(x, y, w, h);

    // Subtle forensic HUD corner brackets
    const bLen = 8;
    ctx.strokeStyle = C.cyan;
    ctx.lineWidth = 2;
    ctx.beginPath();
    // Top-left
    ctx.moveTo(x, y + bLen);
    ctx.lineTo(x, y);
    ctx.lineTo(x + bLen, y);
    // Top-right
    ctx.moveTo(x + w - bLen, y);
    ctx.lineTo(x + w, y);
    ctx.lineTo(x + w, y + bLen);
    // Bottom-left
    ctx.moveTo(x, y + h - bLen);
    ctx.lineTo(x, y + h);
    ctx.lineTo(x + bLen, y + h);
    // Bottom-right
    ctx.moveTo(x + w - bLen, y + h);
    ctx.lineTo(x + w, y + h);
    ctx.lineTo(x + w, y + h - bLen);
    ctx.stroke();

    if (title) {
      ctx.fillStyle = C.panelAlt;
      ctx.fillRect(x + 1, y + 1, w - 2, 29);
      ctx.strokeStyle = borderColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x, y + 30);
      ctx.lineTo(x + w, y + 30);
      ctx.stroke();

      ctx.fillStyle = C.cyan;
      ctx.font = "bold 13px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillText(title, x + 12, y + 15);
    }
  }

  function drawButton(id, x, y, w, h, label, accent = C.cyan, onClick = null) {
    const hovered = state.hoverId === id;
    const pulse = 0.5 + 0.5 * Math.sin(performance.now() * 0.006);
    ctx.save();
    if (hovered) {
      ctx.shadowColor = accent;
      ctx.shadowBlur = 10 + pulse * 6;
    }
    ctx.fillStyle = hovered ? "rgba(0, 247, 255, 0.22)" : C.panelAlt;
    ctx.fillRect(x, y, w, h);
    ctx.strokeStyle = hovered ? accent : C.border;
    ctx.lineWidth = hovered ? 2.2 : 1.3;
    ctx.strokeRect(x, y, w, h);

    ctx.fillStyle = hovered ? "#ffffff" : accent;
    ctx.font = "bold 14px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, x + w / 2, y + h / 2);
    ctx.restore();

    if (onClick) registerBtn(id, x, y, w, h, onClick);
  }

  function drawGridBackground() {
    ctx.fillStyle = C.bg;
    ctx.fillRect(0, 0, W, H);

    ctx.strokeStyle = "rgba(0, 240, 255, 0.04)";
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 40) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, H);
      ctx.stroke();
    }
    for (let y = 0; y < H; y += 40) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(W, y);
      ctx.stroke();
    }

    // Subtle scanline
    if (state.scanlinesEnabled) {
      ctx.fillStyle = "rgba(0, 240, 255, 0.03)";
      ctx.fillRect(0, state.scanY, W, 3);
    }
  }

  function wrapText(text, x, y, maxWidth, lineHeight, color = C.text, font = "14px Consolas, monospace") {
    ctx.fillStyle = color;
    ctx.font = font;
    ctx.textAlign = "left";
    ctx.textBaseline = "top";
    const words = text.split(" ");
    let line = "";
    let curY = y;
    for (let i = 0; i < words.length; i++) {
      const test = line + words[i] + " ";
      if (ctx.measureText(test).width > maxWidth && i > 0) {
        ctx.fillText(line, x, curY);
        line = words[i] + " ";
        curY += lineHeight;
      } else {
        line = test;
      }
    }
    ctx.fillText(line, x, curY);
  }

  // --- Screens ---
  function renderTitle() {
    drawGridBackground();

    drawPanel(240, 110, 720, 490, "SYSTEM // WORKSTATION READY", C.cyan);

    ctx.fillStyle = C.cyan;
    ctx.font = "bold 40px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("G0466 DIGITAL FORENISICS", W / 2, 200);

    ctx.fillStyle = C.muted;
    ctx.font = "15px Consolas, monospace";
    ctx.fillText("INCIDENT RESPONSE & EVIDENCE ANALYSIS WORKSTATION", W / 2, 242);

    drawButton("home_play", 430, 300, 340, 54, "PLAY", C.green, () => {
      sfx.click();
      state.screen = "CASES";
    });

    drawButton("home_instructions", 430, 374, 340, 54, "INSTRUCTIONS", C.cyan, () => {
      sfx.click();
      state.screen = "INSTRUCTIONS";
    });

    drawButton("home_settings", 430, 448, 340, 54, "SETTINGS", C.amber, () => {
      sfx.click();
      state.screen = "SETTINGS";
    });

    ctx.fillStyle = C.muted;
    ctx.font = "12px Consolas, monospace";
    ctx.fillText("WRITE-BLOCKER: ACTIVE  |  CHAIN OF CUSTODY: VERIFIED", W / 2, 558);
  }

  function renderCases() {
    drawGridBackground();

    ctx.fillStyle = C.cyan;
    ctx.font = "bold 30px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.fillText("LEVEL SELECTION", W / 2, 115);

    drawPanel(220, 165, 760, 355, "SELECT A FORENSIC LEVEL (2 LEVELS)", C.cyan);

    CASES.forEach((c, idx) => {
      const cy = 220 + idx * 135;
      drawPanel(245, cy, 710, 110, c.title, C.border);
      wrapText(c.brief, 260, cy + 40, 500, 18, C.text, "13px Consolas, monospace");
      drawButton(`start_${c.id}`, 780, cy + 44, 155, 42, "START LEVEL >", C.green, () => startCase(idx));
    });

    drawButton("cases_back", 360, 555, 210, 46, "< BACK", C.muted, () => {
      sfx.click();
      state.screen = "TITLE";
    });

    drawButton("cases_home", 630, 555, 210, 46, "HOME", C.cyan, () => {
      sfx.click();
      state.screen = "TITLE";
    });
  }

  function renderInstructions() {
    drawGridBackground();

    drawPanel(110, 55, 980, 610, "FORENSIC WORKSTATION // BEGINNER GUIDE", C.cyan);

    // Section 1: Controls & Objectives
    drawPanel(135, 105, 450, 210, "CONTROLS", C.border);
    wrapText(
      "• MOUSE CLICK: Select Evidence Nodes (Logs, Hex, Hash) on the left panel.",
      152,
      148,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "• CLICK TO FLAG: Click suspicious log lines, magic bytes, or mismatched hashes to log them.",
      152,
      198,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "• SUBMIT REPORT: Click the green button at the top-right when ready to answer.",
      152,
      250,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );

    drawPanel(615, 105, 450, 210, "OBJECTIVES", C.border);
    wrapText(
      "1. Examine all 3 virtual evidence nodes in the case.",
      632,
      148,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "2. Trace the intrusion path (how the attacker got in, what file was used, and where data went).",
      632,
      188,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "3. Log all 3 clues and pass the final Forensic Report.",
      632,
      250,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );

    // Section 2: How to Examine Evidence & Rules
    drawPanel(135, 335, 450, 235, "HOW TO EXAMINE EVIDENCE", C.border);
    wrapText(
      "• LOGS: Look for unusual logins, unknown IPs, or USB mounts.",
      152,
      378,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "• HEX: Match the target magic bytes (e.g., 25 50 44 46 for PDF, 50 4B 03 04 for ZIP).",
      152,
      428,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "• HASH: Compare EXP vs. ACT hashes. Flag any [MISMATCH].",
      152,
      490,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );

    drawPanel(615, 335, 450, 235, "INVESTIGATION RULES", C.border);
    wrapText(
      "• INTEGRITY: Clicking normal/safe items causes a false positive (-10% Integrity).",
      632,
      378,
      415,
      20,
      C.amber,
      "13px Consolas, monospace"
    );
    wrapText(
      "• TIME LIMIT: Finish before the timer hits 0:00 or Integrity reaches 0%.",
      632,
      438,
      415,
      20,
      C.text,
      "13px Consolas, monospace"
    );
    wrapText(
      "• SCORING: Earn points for each clue logged, correct report answers, and time left.",
      632,
      498,
      415,
      20,
      C.green,
      "13px Consolas, monospace"
    );

    drawButton("inst_back", 500, 595, 200, 46, "< BACK TO HOME", C.cyan, () => {
      sfx.click();
      state.screen = "TITLE";
    });
  }

  function renderSettings() {
    drawGridBackground();

    drawPanel(300, 140, 600, 420, "WORKSTATION // SETTINGS", C.amber);

    ctx.fillStyle = C.text;
    ctx.font = "16px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillText("Audio Feedback (SFX):", 350, 225);
    drawButton("set_sfx", 620, 201, 220, 48, soundEnabled ? "SFX: ON" : "SFX: OFF", soundEnabled ? C.green : C.red, () => {
      soundEnabled = !soundEnabled;
      saveSettings();
      sfx.click();
    });

    ctx.fillStyle = C.text;
    ctx.textAlign = "left";
    ctx.fillText("Ambient Music:", 350, 295);
    drawButton("set_music", 620, 271, 220, 48, musicEnabled ? "MUSIC: ON" : "MUSIC: OFF", musicEnabled ? C.green : C.red, () => {
      musicEnabled = !musicEnabled;
      updateMusic();
      saveSettings();
      sfx.click();
    });

    ctx.fillStyle = C.text;
    ctx.textAlign = "left";
    ctx.fillText("CRT Scanline Overlay:", 350, 365);
    drawButton(
      "set_scan",
      620,
      341,
      220,
      48,
      state.scanlinesEnabled ? "SCANLINES: ON" : "SCANLINES: OFF",
      state.scanlinesEnabled ? C.green : C.red,
      () => {
        state.scanlinesEnabled = !state.scanlinesEnabled;
        saveSettings();
        sfx.click();
      }
    );

    drawButton("set_back", 500, 470, 200, 46, "< BACK TO HOME", C.cyan, () => {
      sfx.click();
      state.screen = "TITLE";
    });
  }

  function renderPlay() {
    drawGridBackground();
    const c = currentCase();
    const node = c.nodes[state.selectedNodeIdx];

    // Top HUD
    drawPanel(16, 14, W - 32, 54, "", C.cyan);
    ctx.fillStyle = C.cyan;
    ctx.font = "bold 16px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillText(c.title, 32, 41);

    if (c.isTraining) {
      ctx.fillStyle = C.green;
      ctx.fillText("TIME: UNLIMITED", 440, 41);
    } else {
      const mins = Math.floor(state.timeLeft / 60);
      const secs = Math.floor(state.timeLeft % 60).toString().padStart(2, "0");
      ctx.fillStyle = state.timeLeft < 30 ? C.red : C.amber;
      ctx.fillText(`TIME: ${mins}:${secs}`, 440, 41);
    }

    ctx.fillStyle = C.green;
    ctx.fillText(`SCORE: ${state.score}`, 610, 41);

    ctx.fillStyle = state.integrity < 40 ? C.red : C.text;
    ctx.fillText(`INTEGRITY: ${state.integrity}%`, 760, 41);

    drawButton("btn_sfx", 835, 23, 80, 36, soundEnabled ? "SFX:ON" : "SFX:OFF", C.muted, () => {
      soundEnabled = !soundEnabled;
    });

    drawButton("btn_pause", 923, 23, 85, 36, state.paused ? "RESUME" : "PAUSE", C.amber, () => {
      sfx.click();
      state.paused = !state.paused;
    });

    drawButton("btn_report", 1018, 23, 150, 36, "SUBMIT REPORT", C.green, () => {
      sfx.click();
      state.paused = false;
      state.screen = "REPORT";
      state.currentQuestion = 0;
      state.reportAnswers = [];
    });

    // Moving Anti-Forensics Blocker in Level 2
    const blockerActive = !c.isTraining;
    const blockerH = 38;
    const isBlockedAt = (y, h) =>
      blockerActive && state.blockerY < y + h && state.blockerY + blockerH > y;
    drawPanel(16, 82, 270, 420, "EVIDENCE TOPOLOGY", C.border);

    // Draw animated connection lines between virtual evidence nodes
    ctx.save();
    ctx.strokeStyle = "rgba(0, 247, 255, 0.45)";
    ctx.lineWidth = 2;
    ctx.setLineDash([6, 6]);
    ctx.lineDashOffset = -(performance.now() * 0.03);
    ctx.beginPath();
    ctx.moveTo(151, 156);
    ctx.lineTo(151, 350);
    ctx.stroke();
    ctx.restore();

    c.nodes.forEach((n, idx) => {
      const ny = 126 + idx * 92;
      const active = idx === state.selectedNodeIdx;
      const nodeClueDone =
        (n.clueId && state.clues.some((cl) => cl.id === n.clueId)) ||
        (n.lines && n.lines.some((l) => l.clueId && state.clues.some((cl) => cl.id === l.clueId))) ||
        (n.entries && n.entries.some((e) => e.clueId && state.clues.some((cl) => cl.id === e.clueId)));

      drawButton(`node_${n.id}`, 30, ny, 242, 66, `${n.label}`, active ? C.cyan : C.text, () => {
        sfx.click();
        state.selectedNodeIdx = idx;
      });

      // Status indicator dot on each node
      ctx.fillStyle = nodeClueDone ? C.green : C.amber;
      ctx.beginPath();
      ctx.arc(46, ny + 22, 5, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = C.muted;
      ctx.font = "11px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(`[${n.type}] ${n.desc}`, 151, ny + 50);
    });

    // Bottom-Left: Case Brief
    drawPanel(16, 516, 270, 188, "CASE BRIEF", C.border);
    wrapText(c.brief, 28, 558, 246, 17, C.muted, "12px Consolas, monospace");

    // Center Workbench
    drawPanel(300, 82, 610, 622, `WORKBENCH // ${node.label}`, C.cyan);

    if (node.type === "LOGS") {
      ctx.fillStyle = C.muted;
      ctx.font = "13px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.fillText("Click any suspicious log entry to flag it as evidence:", 318, 130);

      node.lines.forEach((line, idx) => {
        const ly = 156 + idx * 54;
        const flagged = line.clueId && state.clues.some((cl) => cl.id === line.clueId);
        const id = `log_${idx}`;
        const hovered = state.hoverId === id;

        ctx.fillStyle = flagged
          ? "rgba(0, 255, 136, 0.14)"
          : hovered
          ? "rgba(0, 240, 255, 0.12)"
          : C.panelAlt;
        ctx.fillRect(318, ly, 574, 44);
        ctx.strokeStyle = flagged ? C.green : hovered ? C.cyan : C.border;
        ctx.strokeRect(318, ly, 574, 44);

        ctx.fillStyle = flagged ? C.green : C.text;
        ctx.font = "13px Consolas, monospace";
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.fillText(line.text, 330, ly + 22);

        registerBtn(id, 318, ly, 574, 44, () => {
          if (isBlockedAt(ly, 44)) {
            state.integrity = Math.max(0, state.integrity - 5);
            sfx.error();
            showToast("BLOCKED BY ANTI-FORENSICS! Time your click (-5% Integrity)", C.red);
            return;
          }
          if (line.suspicious) {
            addClue(line.clueId, line.clueLabel);
          } else if (c.isTraining) {
            sfx.error();
            showToast("Training Hint: Normal activity. Look for ALERT or USB.", C.amber);
          } else {
            state.integrity = Math.max(0, state.integrity - 15);
            sfx.error();
            showToast("False positive! Evidence integrity -15%", C.red);
          }
        });
      });
    } else if (node.type === "HEX") {
      ctx.fillStyle = C.muted;
      ctx.font = "13px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.fillText(`Locate & carve magic header: ${node.magicLabel}`, 318, 126);

      // Forensic Hex Column Header
      ctx.fillStyle = C.cyan;
      ctx.font = "bold 11px Consolas, monospace";
      ctx.fillText("OFFSET    HEXADECIMAL                ASCII", 332, 148);

      node.rows.forEach((row, idx) => {
        const ry = 166 + idx * 60;
        const carved = state.clues.some((cl) => cl.id === node.clueId) && row.target;
        const id = `hex_${idx}`;
        const hovered = state.hoverId === id;

        ctx.fillStyle = carved
          ? "rgba(0, 255, 136, 0.15)"
          : hovered
          ? "rgba(0, 240, 255, 0.12)"
          : C.panelAlt;
        ctx.fillRect(318, ry, 574, 48);
        ctx.strokeStyle = carved ? C.green : hovered ? C.cyan : C.border;
        ctx.strokeRect(318, ry, 574, 48);

        ctx.fillStyle = C.amber;
        ctx.font = "bold 13px Consolas, monospace";
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.fillText(row.offset, 332, ry + 24);

        ctx.fillStyle = carved ? C.green : C.text;
        ctx.fillText(row.bytes, 415, ry + 24);

        ctx.fillStyle = C.cyan;
        ctx.fillText(row.ascii, 700, ry + 24);

        registerBtn(id, 318, ry, 574, 48, () => {
          if (isBlockedAt(ry, 48)) {
            state.integrity = Math.max(0, state.integrity - 5);
            sfx.error();
            showToast("BLOCKED BY ANTI-FORENSICS! Time your click (-5% Integrity)", C.red);
            return;
          }
          if (row.target) {
            addClue(node.clueId, node.clueLabel);
          } else {
            state.integrity = Math.max(0, state.integrity - (c.isTraining ? 0 : 15));
            sfx.error();
            showToast(c.isTraining ? "Training Hint: Look for %PDF-1.7 (25 50 44 46)." : "Invalid sector carved! Integrity -15%", C.red);
          }
        });
      });
    } else if (node.type === "HASH") {
      ctx.fillStyle = C.muted;
      ctx.font = "13px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.fillText("Compare expected vs. actual hashes and flag any mismatch:", 318, 130);

      node.entries.forEach((ent, idx) => {
        const ey = 160 + idx * 82;
        const flagged = ent.clueId && state.clues.some((cl) => cl.id === ent.clueId);
        const id = `hash_${idx}`;
        const hovered = state.hoverId === id;

        ctx.fillStyle = flagged
          ? "rgba(0, 255, 136, 0.14)"
          : hovered
          ? "rgba(0, 240, 255, 0.12)"
          : C.panelAlt;
        ctx.fillRect(318, ey, 574, 68);
        ctx.strokeStyle = flagged ? C.green : hovered ? C.cyan : C.border;
        ctx.strokeRect(318, ey, 574, 68);

        ctx.fillStyle = C.cyan;
        ctx.font = "bold 14px Consolas, monospace";
        ctx.textAlign = "left";
        ctx.textBaseline = "top";
        ctx.fillText(ent.file, 332, ey + 10);

        ctx.fillStyle = C.muted;
        ctx.font = "12px Consolas, monospace";
        ctx.fillText(`EXP: ${ent.expected}`, 332, ey + 30);
        ctx.fillStyle = ent.mismatch ? C.amber : C.text;
        ctx.fillText(`ACT: ${ent.actual}`, 332, ey + 47);

        // Verification status badge
        ctx.fillStyle = ent.mismatch ? C.red : C.green;
        ctx.font = "bold 12px Consolas, monospace";
        ctx.textAlign = "right";
        ctx.fillText(ent.mismatch ? "[MISMATCH]" : "[VERIFIED]", 876, ey + 14);

        registerBtn(id, 318, ey, 574, 68, () => {
          if (isBlockedAt(ey, 68)) {
            state.integrity = Math.max(0, state.integrity - 5);
            sfx.error();
            showToast("BLOCKED BY ANTI-FORENSICS! Time your click (-5% Integrity)", C.red);
            return;
          }
          if (ent.mismatch) {
            addClue(ent.clueId, ent.clueLabel);
          } else {
            state.integrity = Math.max(0, state.integrity - (c.isTraining ? 0 : 15));
            sfx.error();
            showToast(c.isTraining ? "Training Hint: EXP and ACT hashes match here." : "Hash matches baseline! Integrity -15%", C.red);
          }
        });
      });
    }

    // Right Panel: Collected Clues, Analysis & Intrusion Path Builder
    drawPanel(924, 82, 260, 622, `EVIDENCE (${state.clues.length}/3)`, C.border);
    ctx.fillStyle = C.muted;
    ctx.font = "11px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.fillText("WRITE-BLOCKER: ACTIVE", 938, 122);
    ctx.fillText("CUSTODY: VERIFIED", 938, 138);

    if (state.clues.length === 0) {
      wrapText("No clues logged yet. Inspect nodes in the workbench.", 940, 165, 228, 18, C.muted, "13px Consolas, monospace");
    } else {
      ctx.fillStyle = C.cyan;
      ctx.font = "bold 11px Consolas, monospace";
      ctx.fillText("CLICK CLUES TO LINK PATH:", 938, 158);

      state.clues.forEach((cl, idx) => {
        const cy = 172 + idx * 66;
        const isLinked = state.connectedPath.includes(cl.id);
        const isSelected = state.selectedClue === cl.id;
        const id = `clue_${cl.id}`;
        const hovered = state.hoverId === id;

        ctx.fillStyle = isLinked
          ? "rgba(0, 255, 136, 0.16)"
          : isSelected || hovered
          ? "rgba(0, 240, 255, 0.14)"
          : C.panelAlt;
        ctx.fillRect(938, cy, 232, 54);
        ctx.strokeStyle = isLinked ? C.green : isSelected || hovered ? C.cyan : C.border;
        ctx.lineWidth = isLinked || isSelected ? 2 : 1;
        ctx.strokeRect(938, cy, 232, 54);

        const prefix = isLinked ? `[#${state.connectedPath.indexOf(cl.id) + 1}] ` : "✓ ";
        wrapText(`${prefix}${cl.label}`, 948, cy + 10, 212, 16, isLinked ? C.green : C.text, "12px Consolas, monospace");

        registerBtn(id, 938, cy, 232, 54, () => {
          state.selectedClue = cl.id;
          if (isLinked) {
            showToast(`Analyzed: ${cl.label} (Already linked)`, C.cyan);
            sfx.click();
            return;
          }
          // Connect clue to intrusion path (Level 2 enforces exact chronological order)
          if (c.expectedPath) {
            const nextExpected = c.expectedPath[state.connectedPath.length];
            if (cl.id !== nextExpected) {
              state.integrity = Math.max(0, state.integrity - 10);
              sfx.error();
              showToast("INVALID SEQUENCE! Link clues in attack order (-10%)", C.red);
              return;
            }
          }
          state.connectedPath.push(cl.id);
          state.score += 100;
          sfx.clue();
          showToast(`LINKED STEP ${state.connectedPath.length}: ${cl.label}`, C.green);
        });
      });

      // Intrusion Path Summary Box
      const py = 385;
      drawPanel(938, py, 232, 130, "INTRUSION PATH", state.connectedPath.length === 3 ? C.green : C.border);
      if (state.connectedPath.length === 0) {
        wrapText("Select discovered clues above in order to build the attack path.", 950, py + 40, 208, 17, C.muted, "12px Consolas, monospace");
      } else {
        state.connectedPath.forEach((cid, i) => {
          const cObj = state.clues.find((x) => x.id === cid);
          if (cObj) {
            wrapText(`${i + 1}. ${cObj.label}`, 950, py + 38 + i * 28, 208, 14, C.green, "11px Consolas, monospace");
          }
        });
      }
    }

    // Remaining Objectives & Investigation Progress
    const oy = 528;
    drawPanel(938, oy, 232, 160, "OBJECTIVES", C.cyan);
    const obj1Done = state.clues.length === 3;
    const obj2Done = state.connectedPath.length === 3;
    ctx.font = "12px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.textBaseline = "top";

    ctx.fillStyle = obj1Done ? C.green : C.text;
    ctx.fillText(`${obj1Done ? "[✓]" : "[ ]"} Collect Clues (${state.clues.length}/3)`, 950, oy + 42);

    ctx.fillStyle = obj2Done ? C.green : C.text;
    ctx.fillText(`${obj2Done ? "[✓]" : "[ ]"} Link Path (${state.connectedPath.length}/3)`, 950, oy + 72);

    ctx.fillStyle = C.amber;
    ctx.fillText("[ ] Submit Final Report", 950, oy + 102);

    const progressPct = Math.round(((state.clues.length + state.connectedPath.length) / 6) * 100);
    ctx.fillStyle = C.cyan;
    ctx.fillText(`PROGRESS: ${progressPct}%`, 950, oy + 132);

    // Draw Moving Anti-Forensics Blocker over Workbench in Level 2
    if (blockerActive) {
      ctx.fillStyle = "rgba(255, 51, 102, 0.22)";
      ctx.fillRect(306, state.blockerY, 598, blockerH);
      ctx.strokeStyle = C.red;
      ctx.lineWidth = 1.5;
      ctx.strokeRect(306, state.blockerY, 598, blockerH);
      ctx.fillStyle = C.red;
      ctx.font = "bold 11px Consolas, monospace";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText("ANTI-FORENSICS BLOCKER // DO NOT CLICK", 894, state.blockerY + blockerH / 2);
    }

    // Toast Notification
    if (state.toast.timer > 0) {
      ctx.fillStyle = "rgba(8, 13, 22, 0.92)";
      ctx.fillRect(320, 646, 570, 40);
      ctx.strokeStyle = state.toast.color;
      ctx.strokeRect(320, 646, 570, 40);
      ctx.fillStyle = state.toast.color;
      ctx.font = "bold 13px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(state.toast.text, 605, 666);
    }

    // Pause Overlay (blocks underlying clicks when active)
    if (state.paused) {
      state.buttons = [];
      ctx.fillStyle = "rgba(5, 8, 15, 0.82)";
      ctx.fillRect(0, 0, W, H);

      drawPanel(370, 190, 460, 330, "INVESTIGATION PAUSED", C.amber);

      drawButton("pause_resume", 450, 260, 300, 48, "RESUME", C.green, () => {
        sfx.click();
        state.paused = false;
      });

      drawButton("pause_restart", 450, 326, 300, 48, "RESTART LEVEL", C.cyan, () => {
        startCase(state.caseIdx);
      });

      drawButton("pause_home", 450, 392, 300, 48, "EXIT TO HOME", C.red, () => {
        sfx.click();
        state.paused = false;
        state.screen = "TITLE";
      });
    }
  }

  function renderReport() {
    drawGridBackground();
    const c = currentCase();
    const qObj = c.questions[state.currentQuestion];

    drawPanel(220, 120, 760, 460, `FORENSIC REPORT (${state.currentQuestion + 1}/${c.questions.length})`, C.cyan);
    wrapText(qObj.q, 255, 180, 690, 26, C.text, "bold 18px Consolas, monospace");

    qObj.options.forEach((opt, idx) => {
      const oy = 270 + idx * 72;
      drawButton(`ans_${idx}`, 255, oy, 690, 52, opt, C.cyan, () => {
        state.reportAnswers.push(idx === qObj.answer);
        if (idx === qObj.answer) {
          state.score += 300;
          sfx.clue();
        } else {
          sfx.error();
        }
        if (state.currentQuestion + 1 < c.questions.length) {
          state.currentQuestion++;
        } else {
          if (state.connectedPath.length === 3) {
            state.score += 200; // Intrusion Path Completion Bonus
          }
          state.score += Math.floor(state.timeLeft * 2) + state.integrity * 3;
          sfx.win();
          state.screen = "RESULT";
        }
      });
    });

    drawButton("back_play", 255, 515, 180, 40, "< BACK TO LAB", C.muted, () => {
      sfx.click();
      state.screen = "PLAY";
    });
  }

  function renderResult() {
    drawGridBackground();
    const c = currentCase();
    const correctCount = state.reportAnswers.filter(Boolean).length;
    const totalQ = c.questions.length;
    const pathComplete = state.connectedPath.length === 3;
    const isFailed = Boolean(state.failReason) || correctCount < 2;

    const rank = isFailed
      ? "F"
      : correctCount === totalQ && state.clues.length === 3 && pathComplete
      ? "S"
      : "A";

    const headerTitle = isFailed
      ? `INVESTIGATION FAILED // ${state.failReason || "INSUFFICIENT ACCURACY"}`
      : c.id === 1
      ? "LEVEL 1 VICTORY // TRAINING COMPLETE"
      : "LEVEL 2 VICTORY // CASE CLOSED";

    drawPanel(220, 110, 760, 490, headerTitle, isFailed ? C.red : C.green);

    ctx.fillStyle = isFailed ? C.red : C.green;
    ctx.font = "bold 68px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.fillText(isFailed ? "FAILED" : `RANK ${rank}`, W / 2, 205);

    ctx.fillStyle = C.cyan;
    ctx.font = "bold 20px Consolas, monospace";
    ctx.fillText(`FINAL SCORE: ${state.score}`, W / 2, 270);

    ctx.fillStyle = C.text;
    ctx.font = "16px Consolas, monospace";
    ctx.fillText(`Evidence Analyzed: ${state.clues.length} / 3  (+${state.clues.length * 250} pts)`, W / 2, 315);
    ctx.fillText(
      `Intrusion Path Linked: ${state.connectedPath.length} / 3  (${pathComplete ? "+200 Bonus" : "Incomplete"})`,
      W / 2,
      350
    );
    ctx.fillText(`Report Accuracy: ${correctCount} / ${totalQ}  (+${correctCount * 300} pts)`, W / 2, 385);

    drawButton("btn_replay", 260, 470, 200, 48, "REPLAY LEVEL", C.amber, () => {
      startCase(state.caseIdx);
    });

    drawButton("btn_menu", 500, 470, 200, 48, "LEVEL SELECT", C.cyan, () => {
      sfx.click();
      state.screen = "CASES";
    });

    const nextIdx = (state.caseIdx + 1) % CASES.length;
    drawButton("btn_next", 740, 470, 200, 48, "NEXT LEVEL >", C.green, () => {
      startCase(nextIdx);
    });
  }

  // --- Main Loop ---
  let lastTime = performance.now();
  function loop(now) {
    const dt = Math.min(0.1, (now - lastTime) / 1000);
    lastTime = now;

    state.scanY = (state.scanY + 110 * dt) % H;
    if (state.toast.timer > 0) state.toast.timer -= dt;
    if (state.transitionAlpha > 0) state.transitionAlpha = Math.max(0, state.transitionAlpha - dt * 2.2);

    if (state.screen === "PLAY" && !state.paused) {
      if (!currentCase().isTraining) {
        state.timeLeft = Math.max(0, state.timeLeft - dt);
        state.blockerY += state.blockerDir * 135 * dt;
        if (state.blockerY >= 410) {
          state.blockerY = 410;
          state.blockerDir = -1;
        } else if (state.blockerY <= 140) {
          state.blockerY = 140;
          state.blockerDir = 1;
        }
        if (state.timeLeft <= 0) {
          state.failReason = "TIME EXPIRED";
          sfx.error();
          state.screen = "RESULT";
        } else if (state.integrity <= 0) {
          state.failReason = "INTEGRITY LOST";
          sfx.error();
          state.screen = "RESULT";
        }
      }
    }

    state.buttons = [];
    if (state.screen === "TITLE") renderTitle();
    else if (state.screen === "CASES") renderCases();
    else if (state.screen === "INSTRUCTIONS") renderInstructions();
    else if (state.screen === "SETTINGS") renderSettings();
    else if (state.screen === "PLAY") renderPlay();
    else if (state.screen === "REPORT") renderReport();
    else if (state.screen === "RESULT") renderResult();

    // Smooth screen transition fade
    if (state.transitionAlpha > 0) {
      ctx.fillStyle = `rgba(8, 13, 22, ${state.transitionAlpha.toFixed(3)})`;
      ctx.fillRect(0, 0, W, H);
    }

    requestAnimationFrame(loop);
  }

  requestAnimationFrame(loop);
})();
