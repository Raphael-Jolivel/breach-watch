// Shows the breach list, the filters and "My services".
//
// Security rule: text from the data files only reaches the page through
// textContent (see createElement below), never through innerHTML.

import { TEXT, TYPES_FR } from "./i18n.js";

const PAGE_SIZE = 20;
const VISIBLE_STEPS = 2;
const MAX_SERVICES = 100;
const STORAGE_KEY = "breach-watch";

const byId = (id) => document.getElementById(id);

// Everything that can change while the page is open.
const state = {
  breaches: [],
  advice: null,
  generated: "",
  failed: false,
  page: 1,
  language: "en",
  services: [],
};

// --- Saved choices -----------------------------------------------------------

// Reading or writing localStorage can throw, for example in some private modes.
function loadChoices() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY)) ?? {};
    if (saved.language === "fr") state.language = "fr";
    if (Array.isArray(saved.services)) {
      state.services = saved.services
        .filter((name) => typeof name === "string" && normalise(name))
        .slice(0, MAX_SERVICES);
    }
  } catch {
    // Unreadable choices are ignored: the page starts with the defaults.
  }
}

function saveChoices() {
  const { language, services } = state;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ language, services }));
    byId("storage-warning").hidden = true;
  } catch {
    byId("storage-warning").hidden = false;
  }
}

// --- Text helpers ------------------------------------------------------------

// t("page", { page: 1, total: 3 }) gives "Page 1 of 3".
function t(key, values = {}) {
  return fill(TEXT[state.language][key], values);
}

function fill(template, values) {
  return template.replace(/\{(\w+)\}/g, (match, name) => values[name] ?? match);
}

function formatNumber(number) {
  return number.toLocaleString(state.language);
}

function formatDate(isoDate) {
  return new Date(isoDate).toLocaleDateString(state.language, { dateStyle: "long", timeZone: "UTC" });
}

function typeName(type) {
  return (state.language === "fr" && TYPES_FR[type]) || type;
}

// "Société-Générale" becomes "societe generale", so that small differences
// in accents, capitals and punctuation do not matter.
function normalise(text) {
  return text
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
}

// --- Matching ----------------------------------------------------------------

// A service matches when its whole words appear in the breach name, domain or headline:
// "Adobe" matches "Adobe" and "adobe.com", but "Ado" does not.
function matchesService(breach, service) {
  const wanted = normalise(service.replace(/^(https?:\/\/)?(www\.)?/i, ""));
  return wanted !== "" && breach.words.includes(` ${wanted} `);
}

function isMine(breach) {
  return state.services.some((service) => matchesService(breach, service));
}

function findBreaches() {
  const query = normalise(byId("search").value);
  const type = byId("filter-type").value;
  const status = byId("filter-status").value;
  const days = Number(byId("filter-period").value);
  const onlyMine = byId("only-mine").checked;
  const oldest = days ? new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10) : "";

  return state.breaches.filter((breach) =>
    breach.words.includes(query) &&
    (!type || breach.data_types.includes(type)) &&
    (!status || breach.status === status) &&
    breach.added_date >= oldest &&
    (!onlyMine || isMine(breach)));
}

// --- Building the page -------------------------------------------------------

// Create an element. Children can be other elements or plain text.
// append() inserts strings as text, so HTML inside them is never run.
function createElement(tag, className, ...children) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.append(...children);
  return element;
}

function createLink(url, text) {
  // The build script already checked this. Checking again costs nothing.
  if (!url.startsWith("https://")) return text;
  const link = createElement("a", "", text);
  link.href = url;
  link.rel = "noopener noreferrer";
  return link;
}

function createFact(label, value, className = "") {
  return createElement("div", className,
    createElement("dt", "", label),
    createElement("dd", "", value));
}

function createBadges(breach, mine) {
  const badges = createElement("ul", "badges");
  if (mine) badges.append(createElement("li", "my-service", t("myService")));
  badges.append(createElement("li", breach.status === "confirmed" ? "" : "caution", t(breach.status)));
  for (const label of breach.labels) {
    badges.append(createElement("li", "caution", t(label)));
  }
  return badges;
}

// The incident date and the number affected are left out when the source has none.
function createFacts(breach) {
  const facts = createElement("dl", "facts");
  if (breach.incident_date) {
    facts.append(createFact(t("incidentDate"), formatDate(breach.incident_date)));
  }
  const addedLabel = breach.origin === "incident-details" ? "publicDate" : "addedDate";
  facts.append(createFact(t(addedLabel), formatDate(breach.added_date)));

  const affectedLabel = breach.origin === "hibp" ? "affectedEmails" : "affectedPeople";
  if (breach.affected !== null) {
    facts.append(createFact(t(affectedLabel), formatNumber(breach.affected)));
  }
  const types = breach.data_types.map(typeName).join(", ") || t("seeDescription");
  facts.append(createFact(t("leakedData"), types, "wide"));
  return facts;
}

function adviceText(id) {
  const { rules, fallback, unlisted, malware } = state.advice;
  const special = { fallback, unlisted, malware };
  const advice = special[id] ?? rules.find((rule) => rule.id === id);
  return advice[state.language];
}

function createAdvice(breach) {
  const steps = breach.advice.map((id) => createElement("li", "", adviceText(id)));
  const box = createElement("div", "", createElement("h4", "", t("whatToDo")));
  box.append(createElement("ol", "", ...steps.slice(0, VISIBLE_STEPS)));

  const others = steps.slice(VISIBLE_STEPS);
  if (others.length > 0) {
    const list = createElement("ol", "", ...others);
    list.start = VISIBLE_STEPS + 1;
    box.append(createElement("details", "",
      createElement("summary", "", t("moreSteps", { count: others.length })),
      list));
  }
  if (breach.phishing_warning) {
    const warning = fill(state.advice.phishing[state.language], { name: breach.name });
    box.append(createElement("p", "notice", warning));
  }
  return box;
}

function createSources(breach) {
  const paragraph = createElement("p", "sources", t("sources"));
  breach.sources.forEach((url, index) => {
    let text = new URL(url).hostname;
    if (breach.origin === "hibp" && index === 0) text = "Have I Been Pwned";
    if (breach.origin === "incident-details") text = `Incident Details, ${breach.id}`;
    paragraph.append(index === 0 ? " " : ", ", createLink(url, text));
  });
  return paragraph;
}

function createSummary(breach) {
  // Have I Been Pwned descriptions only exist in English.
  const language = breach.summary[state.language] ? state.language : "en";
  const summary = createElement("div", "", createElement("p", "", breach.summary[language]));
  if (breach.headline) {
    summary.prepend(createElement("p", "headline", breach.headline[language]));
  }
  summary.lang = language;
  return summary;
}

function createCard(breach) {
  const mine = isMine(breach);
  const card = createElement("article", mine ? "card mine" : "card",
    createElement("h3", "", breach.name));
  if (breach.domain) card.append(createElement("p", "domain", breach.domain));

  card.append(
    createBadges(breach, mine),
    createFacts(breach),
    createSummary(breach),
    createAdvice(breach),
    createSources(breach));
  return card;
}

function createEmptyMessage() {
  const noServices = byId("only-mine").checked && state.services.length === 0;
  return createElement("p", "empty", t(noServices ? "emptyServices" : "empty"));
}

// --- Showing the current state -----------------------------------------------

function showResults() {
  if (state.failed) {
    byId("result-count").textContent = t("loadError");
    return;
  }
  if (!state.advice) return; // still loading

  const found = findBreaches();
  const pages = Math.max(1, Math.ceil(found.length / PAGE_SIZE));
  state.page = Math.min(state.page, pages);
  const start = (state.page - 1) * PAGE_SIZE;
  const cards = found.slice(start, start + PAGE_SIZE).map(createCard);

  byId("result-count").textContent = t("count", { count: formatNumber(found.length) });
  byId("cards").replaceChildren(...(cards.length ? cards : [createEmptyMessage()]));
  byId("pagination").hidden = pages === 1;
  byId("page-number").textContent = t("page", { page: state.page, total: pages });
  byId("previous").disabled = state.page === 1;
  byId("next").disabled = state.page === pages;
}

function showServices() {
  const items = state.services.map((name) => {
    const count = state.breaches.filter((breach) => matchesService(breach, name)).length;
    const remove = createElement("button", "secondary", t("serviceRemove"));
    remove.type = "button";
    remove.setAttribute("aria-label", t("serviceRemoveLabel", { name }));
    remove.addEventListener("click", () => removeService(name));
    return createElement("li", "",
      createElement("span", "", t("serviceFound", { name, count: formatNumber(count) })),
      remove);
  });
  byId("service-list").replaceChildren(...items);
}

function showTypeFilter() {
  const select = byId("filter-type");
  const selected = select.value;
  const types = [...new Set(state.breaches.flatMap((breach) => breach.data_types))];
  types.sort((a, b) => typeName(a).localeCompare(typeName(b), state.language));

  const createOption = (value, text) => {
    const option = createElement("option", "", text);
    option.value = value;
    return option;
  };
  select.replaceChildren(
    createOption("", t("typeAll")),
    ...types.map((type) => createOption(type, typeName(type))));
  select.value = selected;
}

function showLanguage() {
  document.documentElement.lang = state.language;
  for (const element of document.querySelectorAll("[data-i18n]")) {
    element.textContent = t(element.dataset.i18n);
  }
  for (const element of document.querySelectorAll("[data-i18n-label]")) {
    element.setAttribute("aria-label", t(element.dataset.i18nLabel));
  }
  for (const button of document.querySelectorAll("[data-lang]")) {
    button.setAttribute("aria-pressed", String(button.dataset.lang === state.language));
  }
  if (state.generated) {
    byId("updated").textContent = t("updated", { date: formatDate(state.generated) });
  }
}

function showAll() {
  showLanguage();
  showTypeFilter();
  showServices();
  showResults();
}

// --- User actions ------------------------------------------------------------

function restartList() {
  state.page = 1;
  showResults();
}

function changePage(step) {
  state.page += step;
  showResults();
  byId("results").focus(); // moves keyboard and screen reader users to the top
}

function addService() {
  const input = byId("service-input");
  const name = input.value.trim();
  const isNew = !state.services.some((other) => normalise(other) === normalise(name));
  if (normalise(name) && isNew && state.services.length < MAX_SERVICES) {
    state.services.push(name);
    saveChoices();
  }
  input.value = "";
  showServices();
  restartList();
}

function removeService(name) {
  state.services = state.services.filter((other) => other !== name);
  saveChoices();
  showServices();
  restartList();
  byId("service-input").focus(); // the button that had the focus is gone
}

function resetFilters() {
  for (const id of ["search", "filter-type", "filter-period", "filter-status"]) {
    byId(id).value = "";
  }
  byId("only-mine").checked = false;
  restartList();
}

function connectControls() {
  byId("search").addEventListener("input", restartList);
  for (const id of ["filter-type", "filter-period", "filter-status", "only-mine"]) {
    byId(id).addEventListener("change", restartList);
  }
  byId("reset").addEventListener("click", resetFilters);
  byId("previous").addEventListener("click", () => changePage(-1));
  byId("next").addEventListener("click", () => changePage(1));
  byId("service-add").addEventListener("click", addService);
  byId("service-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter") addService();
  });
  for (const button of document.querySelectorAll("[data-lang]")) {
    button.addEventListener("click", () => {
      state.language = button.dataset.lang;
      saveChoices();
      showAll();
    });
  }
}

// --- Start -------------------------------------------------------------------

async function fetchJson(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

async function start() {
  loadChoices();
  connectControls();
  // On phones, start with the panels closed so that the list is near the top.
  if (matchMedia("(max-width: 55.99rem)").matches) {
    for (const panel of document.querySelectorAll(".panel")) panel.open = false;
  }
  showLanguage();

  try {
    const [data, advice] = await Promise.all([fetchJson("breaches.json"), fetchJson("advice.json")]);
    // Prepare the text used by the search and by "My services" once.
    // The headline helps too: Ikea's breach is listed under its parent company's name.
    state.breaches = data.breaches.map((breach) => {
      const text = `${breach.name} ${breach.domain} ${breach.headline?.en ?? ""}`;
      return { ...breach, words: ` ${normalise(text)} ` };
    });
    state.generated = data.generated;
    state.advice = advice;
  } catch (error) {
    console.error(error);
    state.failed = true;
  }

  const names = [...new Set(state.breaches.map((breach) => breach.name))].sort();
  byId("service-names").append(...names.map((name) => {
    const option = document.createElement("option");
    option.value = name;
    return option;
  }));
  showAll();
}

start();
