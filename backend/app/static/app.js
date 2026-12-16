"use strict";

// Wszystkie dane z raportu wstawiamy przez textContent, nigdy przez innerHTML:
// nagłówki i treść skanowanej strony są niezaufane (ochrona przed XSS).

const GRADES = ["A", "B", "C", "D", "F"];
const PENALTY = { critical: 40, high: 20, medium: 10, low: 5, info: 0 };
const SEVERITY_LABEL = {
  critical: "Krytyczne",
  high: "Wysokie",
  medium: "Średnie",
  low: "Niskie",
  info: "Informacja",
};

const $ = (id) => document.getElementById(id);

function plural(n, one, few, many) {
  if (n === 1) return one;
  const last = n % 10;
  const lastTwo = n % 100;
  if (last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14)) return few;
  return many;
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function showError(message) {
  const box = $("form-error");
  box.textContent = message;
  box.hidden = false;
}

function hostOf(value) {
  try {
    const withScheme = value.includes("://") ? value : `https://${value}`;
    return new URL(withScheme).hostname;
  } catch {
    return value;
  }
}

function setBusy(busy, host) {
  $("submit").disabled = busy;
  $("submit").textContent = busy ? "Sprawdzam…" : "Sprawdź stronę";
  $("progress").hidden = !busy;
  if (host) $("progress-host").textContent = host;
}

function renderEnergyLabel(grade) {
  const list = $("energy");
  list.replaceChildren();
  for (const letter of GRADES) {
    const item = el("li");
    const bar = el("span", letter, "bar");
    bar.setAttribute("aria-hidden", "true");
    item.append(bar);
    if (letter === grade) {
      item.classList.add("is-current");
      item.setAttribute("aria-current", "true");
      const pointer = el("span", letter, "pointer");
      item.append(pointer);
      item.setAttribute("aria-label", `Ocena ${letter}`);
    } else {
      item.setAttribute("aria-label", `Ocena ${letter}`);
    }
    list.append(item);
  }
}

function problemWeight(finding) {
  const base = PENALTY[finding.severity] ?? 0;
  return finding.status === "fail" ? base : base / 2;
}

function collect(report) {
  const problems = [];
  const passed = [];
  const unchecked = [];
  for (const result of report.results) {
    if (result.error) {
      unchecked.push({ title: result.name, description: result.error });
    }
    for (const finding of result.findings) {
      const item = { ...finding, module: result.name };
      if (finding.status === "fail" || finding.status === "warn") problems.push(item);
      else if (finding.status === "error") unchecked.push(item);
      else passed.push(item);
    }
  }
  problems.sort(
    (a, b) =>
      problemWeight(b) - problemWeight(a) ||
      (a.status === "fail" ? -1 : 1) - (b.status === "fail" ? -1 : 1),
  );
  return { problems, passed, unchecked };
}

function renderFixes(problems) {
  const list = $("fixes");
  const template = $("fix-template");
  list.replaceChildren();
  for (const problem of problems) {
    const node = template.content.firstElementChild.cloneNode(true);
    node.dataset.sev = problem.severity;
    node.querySelector(".tag").textContent =
      problem.status === "warn" ? "Do poprawy" : SEVERITY_LABEL[problem.severity];
    node.querySelector(".fix-title").textContent = problem.title;
    node.querySelector(".fix-module").textContent = problem.module;
    node.querySelector(".fix-desc").textContent = problem.description;

    if (problem.recommendation) {
      node.querySelector(".fix-rec").textContent = problem.recommendation;
    } else {
      node.querySelector(".fix-how").remove();
    }
    if (problem.evidence) {
      node.querySelector(".fix-evidence").textContent = `Co znaleźliśmy: ${problem.evidence}`;
    } else {
      node.querySelector(".fix-evidence").remove();
    }
    list.append(node);
  }
  $("fixes-block").hidden = problems.length === 0;
  $("all-good").hidden = problems.length !== 0;
}

function renderPassed(passed, unchecked) {
  const list = $("passed");
  list.replaceChildren();
  for (const item of unchecked) {
    const li = el("li");
    li.append(el("strong", `${item.title}: `), el("span", `nie udało się sprawdzić. ${item.description}`, "muted"));
    list.append(li);
  }
  for (const item of passed) {
    const li = el("li");
    li.append(el("strong", `${item.title}: `), el("span", item.description));
    list.append(li);
  }
  const ok = passed.length;
  let summary = `W porządku: ${ok} ${plural(ok, "punkt", "punkty", "punktów")}`;
  if (unchecked.length) summary += `, nie udało się sprawdzić: ${unchecked.length}`;
  $("passed-summary").textContent = summary;
  $("passed-block").hidden = ok + unchecked.length === 0;
}

function renderReport(report) {
  const { problems, passed, unchecked } = collect(report);
  const fails = problems.filter((p) => p.status === "fail").length;
  const warns = problems.length - fails;
  const total = report.results.reduce((sum, r) => sum + r.findings.length, 0);

  renderEnergyLabel(report.grade);
  $("verdict-site").textContent = report.final_url || report.target;
  $("verdict-grade").textContent = `Ocena ${report.grade}, ${report.score} na 100 punktów`;

  if (problems.length === 0) {
    $("verdict-summary").textContent = "Wszystkie sprawdzone zabezpieczenia są w porządku.";
  } else {
    const parts = [];
    if (fails) parts.push(`${fails} ${plural(fails, "problem", "problemy", "problemów")} do naprawy`);
    if (warns) parts.push(`${warns} ${plural(warns, "rzecz", "rzeczy", "rzeczy")} do poprawy`);
    $("verdict-summary").textContent = `${parts.join(" i ")}.`;
  }
  const time =
    report.duration_ms < 1000
      ? "w mniej niż sekundę"
      : `w ${(report.duration_ms / 1000).toLocaleString("pl-PL", { maximumFractionDigits: 1 })} s`;
  $("verdict-meta").textContent =
    `Sprawdzono ${total} ${plural(total, "punkt", "punkty", "punktów")} ${time}.`;

  renderFixes(problems);
  renderPassed(passed, unchecked);
  $("report").hidden = false;
  $("report").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function errorMessage(response) {
  try {
    const body = await response.json();
    if (typeof body.detail === "string") return body.detail;
  } catch {
    /* brak treści JSON */
  }
  if (response.status === 422) return "Adres strony jest za długi albo niepoprawny.";
  return `Serwer odpowiedział błędem ${response.status}. Spróbuj ponownie za chwilę.`;
}

async function onSubmit(event) {
  event.preventDefault();
  $("form-error").hidden = true;

  const url = $("url").value.trim();
  if (!url) {
    showError("Wpisz adres strony, np. mojakawiarnia.pl.");
    $("url").focus();
    return;
  }
  if (!$("consent").checked) {
    showError("Zaznacz, że to Twoja strona albo masz zgodę jej właściciela.");
    $("consent").focus();
    return;
  }

  $("report").hidden = true;
  setBusy(true, hostOf(url));
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!response.ok) {
      showError(await errorMessage(response));
      return;
    }
    renderReport(await response.json());
  } catch {
    showError("Brak połączenia ze skanerem. Sprawdź, czy serwer działa.");
  } finally {
    setBusy(false);
  }
}

$("scan-form").addEventListener("submit", onSubmit);
