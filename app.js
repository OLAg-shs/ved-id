"use strict";

const $ = (selector) => document.querySelector(selector);
const views = [...document.querySelectorAll(".view")];
let cameraStream = null;
let scanFrame = 0;
let toastTimer = 0;
let installPrompt = null;
let previewUrl = "";
let currentUser = null;
let csrfToken = "";
let selectedDivision = null;

async function apiRequest(path, options = {}) {
  const method = options.method || "GET";
  const headers = { Accept: "application/json" };
  const request = { method, credentials: "same-origin", headers };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    request.body = JSON.stringify(options.body);
  }
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const response = await fetch(path, request);
  if (response.status === 204) return null;
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error("The server returned an invalid response.");
  }
  if (!response.ok) throw new Error(payload.error || "The request could not be completed.");
  return payload;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function showToast(message) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.add("visible");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.remove("visible"), 3200);
}

const ROLE_HIERARCHY = {
  police_field_officer: [],
  police_team_lead: ["police_field_officer"],
  police_supervisor: ["police_team_lead", "police_field_officer"],
  police_regional_supervisor: ["police_supervisor", "police_team_lead", "police_field_officer"],
  police_department_head: ["police_regional_supervisor", "police_supervisor", "police_team_lead", "police_field_officer"],
  police_verifier: [],
  police_auditor: [],
  fda_field_staff: [],
  fda_team_lead: ["fda_field_staff"],
  fda_supervisor: ["fda_team_lead", "fda_field_staff"],
  fda_regional_supervisor: ["fda_supervisor", "fda_team_lead", "fda_field_staff"],
  fda_department_head: ["fda_regional_supervisor", "fda_supervisor", "fda_team_lead", "fda_field_staff"],
  fda_verifier: [],
  fda_auditor: []
};

const ROLE_ALIASES = {
  police_staff: "police_field_officer",
  police_head: "police_department_head",
  fda_staff: "fda_field_staff",
  fda_head: "fda_department_head"
};

function normalizeRole(role) {
  return ROLE_ALIASES[role] || role;
}

function roleInheritsFrom(role, baseRole) {
  const canonical = normalizeRole(role);
  if (canonical === baseRole) return true;
  for (const parent of ROLE_HIERARCHY[canonical] || []) {
    if (roleInheritsFrom(parent, baseRole)) return true;
  }
  return false;
}

function canAccessView(name) {

  if (name === "access" || name === "home") return true;
  if (!currentUser) return false;
  if (name === "police") {

    return currentUser.agency === "police"
      && (roleInheritsFrom(currentUser.role, "police_field_officer")
        || roleInheritsFrom(currentUser.role, "police_verifier")
        || roleInheritsFrom(currentUser.role, "police_head"));
  }
  if (name === "fda") return currentUser.division === "fda";
  if (name === "head-office") return roleInheritsFrom(currentUser.role, `${currentUser.agency}_head`);
  if (name === "messages") return isDepartmentStaff();
  return false;
}

function changeView(name) {
  if (!canAccessView(name)) {
    if (name !== "access") showToast("Sign in and obtain any required department approval first.");
    name = "access";
  }
  const target = document.querySelector(`#view-${name}`);
  if (!target) return;
  for (const view of views) {
    const active = view === target;
    view.classList.toggle("active", active);
    view.hidden = !active;
    view.setAttribute("aria-hidden", String(!active));
  }
  for (const button of document.querySelectorAll("[data-view]")) {
    button.classList.toggle("active", button.dataset.view === name && button.classList.contains("nav-link"));
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function isAgencyReviewer(user = currentUser) {
  if (!user) return false;
  return ["police_verifier", "police_head", "fda_verifier", "fda_head"].some(
    (role) => roleInheritsFrom(user.role, role)
  );
}

function isDepartmentStaff(user = currentUser) {
  if (!user || !user.agency) return false;
  return roleInheritsFrom(user.role, `${user.agency}_field_officer`) || roleInheritsFrom(user.role, `${user.agency}_verifier`);
}

function applyAuthState() {
  const signedIn = Boolean(currentUser);
  if (signedIn) selectedDivision = currentUser.division;
  $("#mainNav").hidden = !signedIn;
  $("#authSignedOut").hidden = signedIn;
  $("#authSignedIn").hidden = !signedIn;
  $("#protectedGovernance").hidden = !signedIn;
  $("#accountButton").hidden = signedIn;
  $("#accountLabel").hidden = !signedIn;
  $("#logoutButton").hidden = !signedIn;
  $("#accountLabel").textContent = signedIn ? currentUser.email : "";
  $("#divisionChooser").hidden = signedIn || Boolean(selectedDivision);
  $("#divisionAuth").hidden = signedIn || !selectedDivision;
  $("#authPanel").classList.toggle("division-auth-active", !signedIn && Boolean(selectedDivision));
  $("#view-access").classList.toggle("has-selected-division", !signedIn && Boolean(selectedDivision));
  $("#accessRequestArea").hidden = !signedIn || currentUser.role !== "public";
  $("#reviewPanel").hidden = !isAgencyReviewer();
  for (const button of document.querySelectorAll(".main-nav [data-view]")) {
    button.hidden = !canAccessView(button.dataset.view);
  }
  if (signedIn) {
    $("#signedInName").textContent = currentUser.display_name;
    $("#accessTitle").textContent = "Your account and access";
    $("#accessIntro").textContent = `Signed in to the ${currentUser.division.toUpperCase()} division.`;
    $("#roleBadge").textContent = currentUser.agency
      ? `${currentUser.agency.toUpperCase()} · ${currentUser.role.replace(`${currentUser.agency}_`, "").toUpperCase()}`
      : "PUBLIC ACCOUNT";
    $("#accountStatus").textContent = currentUser.agency
      ? `Department role: ${currentUser.role}. Account access is scoped to approved features.`
      : `${currentUser.division.toUpperCase()} public account. Department staff features remain locked until separate agency verification and head approval.`;
    $("#accessRequestAgency").value = currentUser.division;
    $("#accessRequestTitle").textContent = `Request ${currentUser.division.toUpperCase()} staff verification`;
    initializeQueues();
    renderAccessRequests();
  } else {
    if (!selectedDivision) {
      $("#accessTitle").textContent = "Choose your division.";
      $("#accessIntro").textContent = "Choose Police or FDA to open that division’s own sign-in or account-creation screen.";
    }
    const activeView = views.find((view) => view.classList.contains("active"));
    if (!activeView || activeView.id !== "view-home") changeView("home");
  }
}

function showAuthMode(mode) {
  const isRegister = mode === "register";
  $("#loginForm").hidden = isRegister;
  $("#registerForm").hidden = !isRegister;
  for (const button of document.querySelectorAll(".auth-tab")) {
    button.classList.toggle("active", button.dataset.authMode === mode);
    button.setAttribute("aria-selected", String(button.dataset.authMode === mode));
  }
}

function openDivisionAuth(division, mode = "login") {
  if (!["police", "fda"].includes(division)) return;
  if (currentUser) {
    if (currentUser.division !== division) {
      showToast("Sign out before opening a different division account.");
      changeView("access");
      return;
    }
    changeView(division === "police" && canAccessView("police") ? "police" : division === "fda" ? "fda" : "access");
    return;
  }
  selectedDivision = division;
  $("#divisionChooser").hidden = true;
  $("#divisionAuth").hidden = false;
  $("#authPanel").classList.add("division-auth-active");
  $("#view-access").classList.add("has-selected-division");
  $("#divisionAuth").classList.toggle("police-auth", division === "police");
  $("#divisionAuth").classList.toggle("fda-auth", division === "fda");
  $("#authDivisionPhoto").src = division === "police"
    ? "/assets/ghana-police-public-domain.jpg"
    : "/assets/ghana-fda-official-banner.jpg";
  $("#authDivisionPhoto").alt = division === "police"
    ? "Ghana Police Service unit in Accra"
    : "Ghana Food and Drugs Authority clinical trials banner";
  $("#authDivisionPhotoLabel").textContent = division === "police"
    ? "GHANA POLICE SERVICE"
    : "GHANA FOOD AND DRUGS AUTHORITY";
  $("#authStoryEyebrow").textContent = division === "police"
    ? "VED-ID · POLICE CONCEPT"
    : "VED-ID · FDA CONCEPT";
  $("#authStoryTitle").textContent = division === "police"
    ? "Public safety starts with verified information."
    : "Product safety starts with clear information.";
  $("#authStoryBody").textContent = division === "police"
    ? "A dedicated sign-in for the Police concept space, with staff tools kept locked until the required review is complete."
    : "A dedicated sign-in for the FDA concept space, with public product tools separate from staff review permissions.";
  $("#authPhotoSource").href = division === "police"
    ? "https://commons.wikimedia.org/wiki/File:All-Women_Militarized_Police_Unit_of_the_Ghana_Police_Service.JPG"
    : "https://fdaghana.gov.gh/";
  $("#authPhotoSource").textContent = division === "police"
    ? "Government of Ghana via Wikimedia Commons · public domain"
    : "Ghana FDA official website";
  $("#accessTitle").textContent = `${division === "police" ? "Police" : "FDA"} division access`;
  $("#accessIntro").textContent = `Sign in or create an account for the ${division.toUpperCase()} division. Account access is limited to this division.`;
  $("#authDivisionEyebrow").textContent = division === "police" ? "FIELD OPERATIONS · POLICE" : "PRODUCT SAFETY · FDA";
  $("#authDivisionTitle").textContent = division === "police" ? "Police division" : "FDA division";
  $("#loginTitle").textContent = `${division === "police" ? "Police" : "FDA"} sign in`;
  $("#registerTitle").textContent = `Create a ${division === "police" ? "Police" : "FDA"} account`;
  $("#divisionAuthNotice").textContent = division === "police"
    ? "New Police accounts do not unlock Police tools. A department verifier must confirm eligibility, then a different department head must approve access. This prototype does not verify identities or connect to Police systems."
    : "FDA accounts can use the public product tools. FDA staff review access is separate and requires department verification and approval. This prototype does not connect to FDA systems.";
  showAuthMode(mode);
  changeView("access");
}

async function restoreSession() {
  try {
    const result = await apiRequest("/api/auth/me");
    currentUser = result.user;
    csrfToken = result.csrf_token;
    applyAuthState();
  } catch {
    currentUser = null;
    csrfToken = "";
    applyAuthState();
  }
}

async function submitAuthForm(event, mode) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const status = $(mode === "login" ? "#loginStatus" : "#registerStatus");
  const values = Object.fromEntries(new FormData(form).entries());
  status.textContent = mode === "login" ? "Signing in…" : "Creating account…";
  try {
    const result = await apiRequest(`/api/auth/${mode}`, {
      method: "POST",
      body: { ...values, division: selectedDivision }
    });
    currentUser = result.user;
    csrfToken = result.csrf_token;
    form.reset();
    applyAuthState();
    changeView(selectedDivision === "police" && currentUser.role === "public" ? "access" : "home");
    showToast(mode === "login" ? "Signed in." : "Account created.");
  } catch (error) {
    status.textContent = error.message;
  }
}

async function signOut() {
  try {
    await apiRequest("/api/auth/logout", { method: "POST", body: {} });
  } catch (error) {
    showToast(error.message);
    return;
  }
  currentUser = null;
  csrfToken = "";
  selectedDivision = null;
  $("#divisionChooser").hidden = false;
  $("#divisionAuth").hidden = true;
  applyAuthState();
  changeView("home");
  showToast("Signed out.");
}

function accessStatusText(request) {
  const statusText = {
    pending_verification: "Waiting for agency membership verification",
    verified: "Verified; waiting for a separate department-head decision",
    approved: "Approved by the department head",
    rejected: "Not approved"
  }[request.status] || request.status;
  return `${request.agency.toUpperCase()} · ${statusText}${request.decision_note ? ` · ${request.decision_note}` : ""}`;
}

async function renderAccessRequests() {
  if (!currentUser) return;
  try {
    const requests = await apiRequest("/api/access-requests");
    if (currentUser.role === "public") {
      $("#myAccessRequests").innerHTML = requests.length
        ? requests.map((request) => `<article class="queue-item"><strong>${escapeHtml(request.agency.toUpperCase())} access request</strong><span>${escapeHtml(accessStatusText(request))}</span><small>${escapeHtml(safeLocalTimestamp(request.created_at))}</small></article>`).join("")
        : "";
      return;
    }
    if (!isAgencyReviewer()) return;
    const queues = [$("#accessReviewQueue"), $("#headAccessQueue")].filter(Boolean);
    if (!requests.length) {
      for (const queue of queues) queue.innerHTML = `<p class="empty-queue">No requests are waiting for your department.</p>`;
      return;
    }
    const markup = requests.map((request) => {
      const isVerifier = roleInheritsFrom(currentUser.role, `${currentUser.agency}_verifier`);
      const isHead = roleInheritsFrom(currentUser.role, `${currentUser.agency}_head`);
      const actions = isVerifier && request.status === "pending_verification"
        ? `<button type="button" data-action="verify" data-request="${escapeHtml(request.id)}">Verify membership</button><button type="button" data-action="reject" data-request="${escapeHtml(request.id)}">Reject</button>`
        : isHead && request.status === "verified"
          ? `<button type="button" data-action="approve" data-request="${escapeHtml(request.id)}">Approve access</button><button type="button" data-action="reject" data-request="${escapeHtml(request.id)}">Reject</button>`
          : "";
      return `<article class="review-item"><strong>${escapeHtml(request.display_name)} · ${escapeHtml(request.email)}</strong><span>${escapeHtml(request.agency.toUpperCase())} · ${escapeHtml(request.status.replaceAll("_", " "))}</span><small>Reason: ${escapeHtml(request.reason)}</small>${actions ? `<div class="review-actions">${actions}</div>` : ""}</article>`;
    }).join("");
    for (const queue of queues) queue.innerHTML = markup;
  } catch (error) {
    if (error.message !== "Sign in to continue.") showToast(error.message);
  }
}

async function loadHeadOffice() {
  const directory = $("#staffDirectory");
  if (!directory || !canAccessView("head-office")) return;
  try {
    const [staff, audit, cases] = await Promise.all([
      apiRequest("/api/staff/directory"),
      apiRequest("/api/staff/audit"),
      apiRequest(`/api/reports/${currentUser.agency}`)
    ]);
    $("#headCaseQueue").innerHTML = cases.length
      ? cases.map((report) => renderReportCard(currentUser.agency, report)).join("")
      : `<p class="empty-queue">No department reports or observations have been submitted.</p>`;
    if (!staff.length) {
      directory.innerHTML = `<p class="empty-queue">No active staff accounts are recorded in this division.</p>`;
    } else {
      directory.innerHTML = staff.map((member) => `
        <article class="staff-card">
          <div class="staff-card-heading"><div><strong>${escapeHtml(member.display_name)}</strong><span>${escapeHtml(member.role.replaceAll("_", " "))}</span><small>${escapeHtml(member.email)}</small></div></div>
          <form class="staff-deployment-form" data-staff-profile="${escapeHtml(member.id)}">
            <label>Demo deployment / unit<input name="deployment" maxlength="80" value="${escapeHtml(member.deployment)}" placeholder="e.g. Sample station · demo"></label>
            <button class="button button-secondary" type="submit">Save deployment</button>
          </form>
          ${member.id !== currentUser.id ? `<button class="text-button staff-remove" type="button" data-remove-staff="${escapeHtml(member.id)}">Remove department access</button>` : ""}
        </article>`).join("");
    }
    const auditList = $("#staffAudit");
    auditList.innerHTML = audit.length
      ? audit.map((entry) => `<article class="queue-item"><strong>${escapeHtml(entry.action.replaceAll("_", " "))}</strong><span>${escapeHtml(entry.subject_name || entry.subject_email || "Account")} · ${escapeHtml(entry.actor_role.replaceAll("_", " "))}</span><small>${escapeHtml(safeLocalTimestamp(entry.created_at))} · ${escapeHtml(entry.actor_name)}</small>${entry.details ? `<p>${escapeHtml(entry.details)}</p>` : ""}</article>`).join("")
      : `<p class="empty-queue">No staff-management changes have been recorded.</p>`;
    await renderAccessRequests();
  } catch (error) {
    directory.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

async function submitStaffInvite(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  const status = $("#staffInviteStatus");
  status.textContent = "Submitting staff invitation for verification…";
  try {
    await apiRequest("/api/staff/invitations", {
      method: "POST",
      body: {
        email: limitText(data.get("email"), 254),
        reason: limitText(data.get("reason"), 500)
      }
    });
    form.reset();
    status.textContent = "Invitation started. A verifier must confirm membership before a different department head can approve access.";
    await renderAccessRequests();
    showToast("Staff access request sent for verification.");
  } catch (error) {
    status.textContent = error.message;
  }
}

async function saveStaffDeployment(event) {
  event.preventDefault();
  const form = event.target.closest("form[data-staff-profile]");
  if (!form || !form.reportValidity()) return;
  const field = new FormData(form).get("deployment");
  try {
    await apiRequest(`/api/staff/${encodeURIComponent(form.dataset.staffProfile)}/deployment`, {
      method: "POST",
      body: { deployment: limitText(field, 80) }
    });
    showToast("Demo deployment updated.");
    await loadHeadOffice();
  } catch (error) {
    showToast(error.message);
  }
}

async function removeStaffMember(event) {
  const button = event.target.closest("button[data-remove-staff]");
  if (!button) return;
  if (!window.confirm("Remove this person's department access? Their sessions will end and the account will return to public access; the account and report history remain.")) return;
  button.disabled = true;
  try {
    await apiRequest(`/api/staff/${encodeURIComponent(button.dataset.removeStaff)}/remove`, {
      method: "POST",
      body: {}
    });
    showToast("Department access removed; active sessions were revoked.");
    await loadHeadOffice();
  } catch (error) {
    showToast(error.message);
    button.disabled = false;
  }
}

async function loadMessages() {
  if (!isDepartmentStaff()) return;
  const recipient = $("#messageRecipient");
  const list = $("#messageList");
  try {
    const [recipients, messages] = await Promise.all([
      apiRequest("/api/message-recipients"),
      apiRequest("/api/messages")
    ]);
    const selected = recipient.value;
    recipient.innerHTML = `<option value="">Choose an authorized colleague</option>${recipients.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.agency.toUpperCase())} · ${escapeHtml(item.role.replaceAll("_", " "))} · ${escapeHtml(item.display_name)}</option>`).join("")}`;
    if (recipients.some((item) => item.id === selected)) recipient.value = selected;
    if (!recipients.length) recipient.innerHTML = `<option value="">No authorized colleagues are available</option>`;
    list.innerHTML = messages.length
      ? messages.map((message) => {
        const sent = message.sender_id === currentUser.id;
        const peer = sent ? message.recipient_name : message.sender_name;
        const direction = sent ? "To" : "From";
        return `<article class="message-card"><div><strong>${direction} ${escapeHtml(peer)}</strong><span>${escapeHtml(message.created_at)}</span></div><p>${escapeHtml(message.body)}</p></article>`;
      }).join("")
      : `<p class="empty-queue">No messages yet.</p>`;
  } catch (error) {
    list.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

async function submitStaffMessage(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const data = new FormData(form);
  const status = $("#messageSendStatus");
  try {
    await apiRequest("/api/messages", {
      method: "POST",
      body: {
        recipient_id: limitText(data.get("recipient_id"), 100),
        body: limitText(data.get("body"), 2000)
      }
    });
    form.elements.namedItem("body").value = "";
    status.textContent = "Message sent to the selected staff account.";
    await loadMessages();
  } catch (error) {
    status.textContent = error.message;
  }
}

async function submitAccessRequest(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const status = $("#accessRequestStatus");
  status.textContent = "Submitting access request…";
  try {
    await apiRequest("/api/access-requests", {
      method: "POST",
      body: {
        ...Object.fromEntries(new FormData(form).entries()),
        agency: currentUser.division
      }
    });
    form.reset();
    status.textContent = "Request submitted. Tools remain locked until verification and separate head approval.";
    await renderAccessRequests();
  } catch (error) {
    status.textContent = error.message;
  }
}

async function reviewAccessRequest(event) {
  const button = event.target.closest("button[data-action][data-request]");
  if (!button) return;
  const action = button.dataset.action;
  const requestId = button.dataset.request;
  if (action === "approve" && !window.confirm("Approve this request and enable the approved department staff role?")) return;
  if (action === "reject" && !window.confirm("Reject this access request?")) return;
  button.disabled = true;
  try {
    await apiRequest(`/api/access-requests/${encodeURIComponent(requestId)}/${action}`, {
      method: "POST",
      body: {}
    });
    await renderAccessRequests();
    showToast(action === "approve" ? "Department access approved." : action === "reject" ? "Request rejected." : "Membership verification recorded.");
  } catch (error) {
    showToast(error.message);
    await renderAccessRequests();
  }
}

function setConnectionStatus() {
  const status = $("#connectionStatus");
  const label = status.querySelector("span");
  const online = navigator.onLine;
  status.classList.toggle("offline", !online);
  label.textContent = online ? "Network online" : "Offline";
}

function formatDate(value) {
  if (!value) return "Not available";
  const parsed = new Date(`${value}T00:00:00`);
  return Number.isNaN(parsed.getTime())
    ? "Not available"
    : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function daysUntil(value) {
  const expiry = new Date(`${value}T00:00:00`);
  if (Number.isNaN(expiry.getTime())) return null;
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  return Math.ceil((expiry.getTime() - today.getTime()) / 86400000);
}

function renderVehicleRecord(record) {
  const root = $("#vehicleResult");
  if (!record) {
    root.innerHTML = `<div class="not-found"><strong>No matching demo record.</strong><br>This is not a real-world check and does not mean a vehicle is unregistered, stolen, or safe to drive. Verify through authorized official channels.</div>`;
    return;
  }
  const flagClass = record.registrationStatus.startsWith("Registered") ? "product-status-good" : "product-status-warn";
  root.innerHTML = `
    <div class="record-result">
      <div class="record-result-head"><strong>${escapeHtml(record.plate)}</strong><span>Fictional record</span></div>
      <div class="result-grid">
        <div class="result-field"><small>Demo record ID</small><strong>${escapeHtml(record.recordId)}</strong></div>
        <div class="result-field"><small>Registration record</small><strong class="${flagClass}">${escapeHtml(record.registrationStatus)}</strong></div>
        <div class="result-field"><small>Vehicle</small><strong>${escapeHtml(`${record.year} ${record.make} · ${record.model}`)}</strong></div>
        <div class="result-field"><small>Colour</small><strong>${escapeHtml(record.colour)}</strong></div>
        <div class="result-field"><small>Owner reference</small><strong>${escapeHtml(record.ownerRef)}</strong></div>
        <div class="result-field"><small>Demo registration date</small><strong>${escapeHtml(formatDate(record.registrationExpiry))}</strong></div>
      </div>
      <div class="record-result-actions"><button class="button button-secondary" type="button" data-start-vehicle-report="${escapeHtml(record.plate)}">Start demo observation</button></div>
      <p class="record-disclaimer">${escapeHtml(record.alert)} Not an official Police, DVLA, or stolen-vehicle database result.</p>
    </div>`;
}

function startVehicleReport(plate) {
  const field = $("#vehicleReportForm").elements.namedItem("plate");
  field.value = plate;
  $("#vehicleReportForm").scrollIntoView({ behavior: "smooth", block: "start" });
  field.focus({ preventScroll: true });
}

async function handleVehicleSearch(value) {
  try {
    const result = await apiRequest(`/api/demo/vehicles?q=${encodeURIComponent(value)}`);
    renderVehicleRecord(result.record);
  } catch (error) {
    $("#vehicleResult").textContent = error.message;
  }
}

function renderProductRecord(record) {
  const root = $("#productResult");
  if (!record) {
    root.innerHTML = `<div class="not-found"><strong>No matching demo product.</strong><br>This is not an FDA lookup and does not establish that a real product is registered, unregistered, genuine, or unsafe. Check the package and contact Ghana FDA through its official channels.</div>`;
    return;
  }
  const days = daysUntil(record.expiry);
  const dateText = days == null
    ? "Expiry date could not be read."
    : days < 0
      ? `Expired ${Math.abs(days)} day${Math.abs(days) === 1 ? "" : "s"} ago in this demo`
      : days === 0
        ? "Expiry date is today in this demo"
        : `${days} day${days === 1 ? "" : "s"} remaining in this demo`;
  const statusClass = days != null && days < 0
    ? "product-status-bad"
    : days != null && days <= 30
      ? "product-status-warn"
      : "product-status-good";
  root.innerHTML = `
    <div class="record-result">
      <div class="record-result-head product-result-head"><strong>${escapeHtml(record.name)}</strong><span>Fictional product</span></div>
      <div class="result-grid">
        <div class="result-field"><small>Demo code / barcode</small><strong>${escapeHtml(record.code)} · ${escapeHtml(record.barcode)}</strong></div>
        <div class="result-field"><small>Category</small><strong>${escapeHtml(record.category)}</strong></div>
        <div class="result-field"><small>Company</small><strong>${escapeHtml(record.company)}</strong></div>
        <div class="result-field"><small>Demo registration</small><strong>${escapeHtml(record.registrationNo)} · ${escapeHtml(record.status)}</strong></div>
        <div class="result-field"><small>Manufactured</small><strong>${escapeHtml(formatDate(record.manufacture))}</strong></div>
        <div class="result-field"><small>Expiry date</small><strong>${escapeHtml(formatDate(record.expiry))}</strong></div>
        <div class="result-field"><small>Batch</small><strong>${escapeHtml(record.batch)}</strong></div>
      </div>
      <div class="date-callout ${statusClass}"><strong>${escapeHtml(dateText)}</strong><span>Calculated from this device's date; check the label on the actual pack.</span></div>
      <p class="record-disclaimer">Fictional demonstration only. A barcode can be copied or counterfeited; a scan alone does not verify authenticity or FDA registration.</p>
    </div>`;
}

async function handleProductSearch(value) {
  try {
    const result = await apiRequest(`/api/demo/products?q=${encodeURIComponent(value)}`);
    renderProductRecord(result.record);
  } catch (error) {
    $("#productResult").textContent = error.message;
  }
}

function safeLocalTimestamp(value) {
  return new Date(value).toLocaleString();
}

async function renderReportQueue(agency) {
  const isVehicle = agency === "police";
  const list = $(isVehicle ? "#vehicleQueue" : "#productQueue");
  const count = $(isVehicle ? "#vehicleQueueCount" : "#productQueueCount");
  try {
    const reports = await apiRequest(`/api/reports/${agency}`);
    count.textContent = String(reports.length);
    if (!reports.length) {
      list.innerHTML = `<p class="empty-queue">No ${isVehicle ? "observations" : "concerns"} have been submitted.</p>`;
      return;
    }
    list.innerHTML = reports.map((report) => renderReportCard(agency, report)).join("");
  } catch (error) {
    count.textContent = "!";
    list.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

function renderReportCard(agency, report) {
  const events = report.events || [];
  return `
    <article class="queue-item">
      <strong>${escapeHtml(report.subject)}</strong>
      <span>${escapeHtml(report.category)} · ${escapeHtml(report.status.replaceAll("_", " "))}</span>
      <small>${escapeHtml(safeLocalTimestamp(report.created_at))}${report.reporter_name ? ` · ${escapeHtml(report.reporter_name)} (${escapeHtml(report.reporter_email)})` : ""}</small>
      <p>${escapeHtml(report.details)}</p>
      <details class="report-history"><summary>Case history · ${events.length} update${events.length === 1 ? "" : "s"}</summary><ol>${events.map((event) => `<li><strong>${escapeHtml(event.action.replaceAll("_", " "))}</strong><span>${escapeHtml(event.actor_role.replaceAll("_", " "))} · ${escapeHtml(safeLocalTimestamp(event.created_at))}</span>${event.note ? `<p>${escapeHtml(event.note)}</p>` : ""}</li>`).join("")}</ol></details>
      ${report.has_photo ? `<img class="report-photo" src="/api/reports/${encodeURIComponent(report.id)}/photo" alt="Photo attached to ${escapeHtml(report.subject)} report" loading="lazy">` : ""}
      ${reportActions(agency, report)}
    </article>`;
}

function reportActions(agency, report) {
  const canReview = Boolean(currentUser)
    && currentUser.agency === agency
    && (roleInheritsFrom(currentUser.role, `${agency}_verifier`)
      || roleInheritsFrom(currentUser.role, `${agency}_head`)
      || (agency === "fda" && roleInheritsFrom(currentUser.role, "fda_staff")));
  if (!canReview) return "";
  const actions = [
    ["under_review", "Mark in review"],
    ["needs_information", "Request information"],
    ["resolved", "Resolve"],
    ["closed", "Close"]
  ].filter(([status]) => status !== report.status);
  return `<div class="review-actions">${actions.map(([status, title]) => `<button type="button" data-report-status="${status}" data-report-id="${escapeHtml(report.id)}" data-agency="${agency}">${title}</button>`).join("")}</div>`;
}

async function updateReportStatus(event) {
  const button = event.target.closest("button[data-report-status][data-report-id]");
  if (!button) return;
  const note = window.prompt("Optional review note (visible in this report's case history):", "");
  if (note === null) return;
  if (note.trim().length > 300) {
    showToast("Review notes must be 300 characters or fewer.");
    return;
  }
  button.disabled = true;
  try {
    await apiRequest(`/api/reports/${encodeURIComponent(button.dataset.reportId)}/status`, {
      method: "POST",
      body: { status: button.dataset.reportStatus, note: note.trim() }
    });
    if (button.closest("#headCaseQueue")) await loadHeadOffice();
    else await renderReportQueue(button.dataset.agency);
    showToast("Report status updated and recorded.");
  } catch (error) {
    showToast(error.message);
    button.disabled = false;
  }
}

function limitText(value, maxLength) {
  return String(value || "").trim().slice(0, maxLength);
}

async function submitVehicleReport(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const formData = new FormData(form);
  const plate = limitText(formData.get("plate"), 20);
  try {
    const result = await apiRequest("/api/reports/police", {
      method: "POST",
      body: {
        subject: plate,
        category: limitText(formData.get("category"), 100),
        details: limitText(formData.get("details"), 500)
      }
    });
    await renderReportQueue("police");
    form.reset();
    $("#vehicleReportStatus").textContent = `Observation ${result.id} saved in this VED-ID installation. Approved Police reviewers can see it; it has not been sent to Police or an official registry.`;
    showToast("Observation submitted to this VED-ID server.");
  } catch (error) {
    $("#vehicleReportStatus").textContent = error.message;
  }
}

function compressPhoto(file) {
  return new Promise((resolve, reject) => {
    if (!file || !file.type.startsWith("image/")) {
      reject(new Error("Choose a valid image file."));
      return;
    }
    if (file.size > 12 * 1024 * 1024) {
      reject(new Error("Choose an image smaller than 12 MB."));
      return;
    }
    const image = new Image();
    const objectUrl = URL.createObjectURL(file);
    image.onload = () => {
      URL.revokeObjectURL(objectUrl);
      const scale = Math.min(1, 1500 / Math.max(image.naturalWidth, image.naturalHeight));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
      canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
      const context = canvas.getContext("2d", { alpha: false });
      if (!context) {
        reject(new Error("This browser could not process the photo."));
        return;
      }
      context.drawImage(image, 0, 0, canvas.width, canvas.height);
      canvas.toBlob((blob) => {
        if (!blob) {
          reject(new Error("This browser could not prepare the photo."));
          return;
        }
        resolve(blob);
      }, "image/jpeg", 0.78);
    };
    image.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error("The selected file could not be opened as an image."));
    };
    image.src = objectUrl;
  });
}

function blobToDataUrl(blob) {
  if (blob.size > 1_800_000) {
    return Promise.reject(new Error("Compressed photo must be smaller than 1.8 MB."));
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("The photo could not be prepared for upload."));
    reader.readAsDataURL(blob);
  });
}

async function submitProductReport(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const formData = new FormData(form);
  const file = $("#productPhoto").files[0];
  const submitButton = form.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  $("#productReportStatus").textContent = "Submitting securely to this VED-ID server…";
  try {
    const photo = file ? await compressPhoto(file) : null;
    const result = await apiRequest("/api/reports/fda", {
      method: "POST",
      body: {
        subject: limitText(formData.get("product"), 100),
        category: limitText(formData.get("category"), 100),
        details: limitText(formData.get("details"), 700),
        photo_data: photo ? await blobToDataUrl(photo) : null
      }
    });
    await renderReportQueue("fda");
    form.reset();
    clearPhotoPreview();
    $("#productReportStatus").textContent = `Concern ${result.id} saved in this VED-ID installation. FDA division reviewers can see it; it has not been sent to FDA or an official registry.`;
    showToast("Product concern submitted to this VED-ID server.");
  } catch (error) {
    $("#productReportStatus").textContent = error.message;
  } finally {
    submitButton.disabled = false;
  }
}

function clearPhotoPreview() {
  const preview = $("#photoPreview");
  preview.hidden = true;
  preview.removeAttribute("src");
  if (previewUrl) URL.revokeObjectURL(previewUrl);
  previewUrl = "";
}

function previewProductPhoto(event) {
  clearPhotoPreview();
  const file = event.currentTarget.files[0];
  if (!file) return;
  if (!file.type.startsWith("image/")) {
    $("#productReportStatus").textContent = "Choose an image file for the product photo.";
    return;
  }
  previewUrl = URL.createObjectURL(file);
  const preview = $("#photoPreview");
  preview.src = previewUrl;
  preview.hidden = false;
}

async function startBarcodeScanner(kind) {
  stopBarcodeScanner();
  const panel = $(kind === "vehicle" ? "#vehicleScannerPanel" : "#productScannerPanel");
  const video = $(kind === "vehicle" ? "#vehicleScannerVideo" : "#productScannerVideo");
  const status = $(kind === "vehicle" ? "#vehicleScannerStatus" : "#productScannerStatus");
  const input = kind === "vehicle" ? $("#vehicleQuery") : $("#productQuery");
  const form = kind === "vehicle" ? $("#vehicleSearchForm") : $("#productSearchForm");
  if (!("BarcodeDetector" in window)) {
    status.textContent = "Barcode scanning is not supported in this browser. Type a demo plate/code above.";
    panel.hidden = false;
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    status.textContent = "Camera is unavailable here. Type a demo plate/code above.";
    panel.hidden = false;
    return;
  }
  try {
    const detector = new BarcodeDetector({
      formats: ["qr_code", "code_128", "code_39", "ean_13", "ean_8", "upc_a", "upc_e"]
    });
    cameraStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false
    });
    video.srcObject = cameraStream;
    panel.hidden = false;
    status.textContent = "Point the camera at a demo QR or barcode. No image is uploaded.";
    await video.play();
    const detect = async () => {
      if (!cameraStream) return;
      try {
        const codes = await detector.detect(video);
        if (codes.length && codes[0].rawValue) {
          input.value = codes[0].rawValue.trim();
          stopBarcodeScanner();
          form.requestSubmit();
          return;
        }
      } catch {
        status.textContent = "Could not read the code. Try brighter light or type the demo code.";
      }
      scanFrame = window.requestAnimationFrame(detect);
    };
    scanFrame = window.requestAnimationFrame(detect);
  } catch (error) {
    status.textContent = error.name === "NotAllowedError"
      ? "Camera permission was denied. Type a demo plate/code above."
      : "Could not start camera scanning. Type a demo plate/code above.";
    panel.hidden = false;
  }
}

function stopBarcodeScanner() {
  if (scanFrame) window.cancelAnimationFrame(scanFrame);
  scanFrame = 0;
  if (cameraStream) {
    for (const track of cameraStream.getTracks()) track.stop();
  }
  cameraStream = null;
  $("#vehicleScannerVideo").srcObject = null;
  $("#productScannerVideo").srcObject = null;
  $("#vehicleScannerPanel").hidden = true;
  $("#productScannerPanel").hidden = true;
}

function installNavigation() {
  for (const button of document.querySelectorAll("[data-view]")) {
    button.addEventListener("click", () => changeView(button.dataset.view));
  }
  for (const link of document.querySelectorAll("[data-view-link]")) {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      changeView(link.dataset.viewLink);
    });
  }
}

async function initializeQueues() {
  const queues = [];
  if (canAccessView("police")) queues.push(renderReportQueue("police"));
  if (currentUser?.division === "fda") queues.push(renderReportQueue("fda"));
  if (canAccessView("head-office")) queues.push(loadHeadOffice());
  if (isDepartmentStaff()) queues.push(loadMessages());
  return Promise.all(queues);
}

function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  navigator.serviceWorker.register("/sw.js")
    .then(() => {})
    .catch(() => showToast("Offline caching is unavailable in this browser."));
}

function initializeInstallPrompt() {
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    installPrompt = event;
    $("#installApp").hidden = false;
  });
  $("#installApp").addEventListener("click", async () => {
    if (!installPrompt) return;
    installPrompt.prompt();
    await installPrompt.userChoice;
    installPrompt = null;
    $("#installApp").hidden = true;
  });
}

function initialize() {
  installNavigation();
  for (const button of document.querySelectorAll("[data-auth-division]")) {
    button.addEventListener("click", () => openDivisionAuth(button.dataset.authDivision, button.dataset.authMode));
  }
  for (const button of document.querySelectorAll(".auth-tab")) {
    button.addEventListener("click", () => showAuthMode(button.dataset.authMode));
  }
  $("#backToDivisions").addEventListener("click", () => {
    selectedDivision = null;
    $("#divisionChooser").hidden = false;
    $("#divisionAuth").hidden = true;
    $("#authPanel").classList.remove("division-auth-active");
    $("#view-access").classList.remove("has-selected-division");
    $("#accessTitle").textContent = "Choose your division.";
    $("#accessIntro").textContent = "Choose Police or FDA to open that division’s own sign-in or account-creation screen.";
  });
  $("#loginForm").addEventListener("submit", (event) => submitAuthForm(event, "login"));
  $("#registerForm").addEventListener("submit", (event) => submitAuthForm(event, "register"));
  $("#logoutButton").addEventListener("click", signOut);
  $("#accessRequestForm").addEventListener("submit", submitAccessRequest);
  $("#accessReviewQueue").addEventListener("click", reviewAccessRequest);
  $("#headAccessQueue").addEventListener("click", reviewAccessRequest);
  $("#staffInviteForm").addEventListener("submit", submitStaffInvite);
  $("#staffDirectory").addEventListener("submit", saveStaffDeployment);
  $("#staffDirectory").addEventListener("click", removeStaffMember);
  $("#staffMessageForm").addEventListener("submit", submitStaffMessage);
  $("#refreshMessages").addEventListener("click", loadMessages);
  $("#refreshHeadCases").addEventListener("click", loadHeadOffice);
  $("#accountButton").addEventListener("click", () => changeView("access"));
  $("#vehicleSearchForm").addEventListener("submit", (event) => {
    event.preventDefault();
    handleVehicleSearch($("#vehicleQuery").value);
  });
  $("#productSearchForm").addEventListener("submit", (event) => {
    event.preventDefault();
    handleProductSearch($("#productQuery").value);
  });
  for (const button of document.querySelectorAll("[data-vehicle]")) {
    button.addEventListener("click", () => {
      changeView("police");
      $("#vehicleQuery").value = button.dataset.vehicle;
      handleVehicleSearch(button.dataset.vehicle);
    });
  }
  $("#vehicleResult").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-start-vehicle-report]");
    if (button) startVehicleReport(button.dataset.startVehicleReport);
  });
  for (const button of document.querySelectorAll("[data-product]")) {
    button.addEventListener("click", () => {
      changeView("fda");
      $("#productQuery").value = button.dataset.product;
      handleProductSearch(button.dataset.product);
    });
  }
  $("#vehicleReportForm").addEventListener("submit", submitVehicleReport);
  $("#productReportForm").addEventListener("submit", submitProductReport);
  $("#vehicleQueue").addEventListener("click", updateReportStatus);
  $("#productQueue").addEventListener("click", updateReportStatus);
  $("#headCaseQueue").addEventListener("click", updateReportStatus);
  $("#productPhoto").addEventListener("change", previewProductPhoto);
  $("#startVehicleScan").addEventListener("click", () => startBarcodeScanner("vehicle"));
  $("#startProductScan").addEventListener("click", () => startBarcodeScanner("product"));
  for (const button of document.querySelectorAll(".stopScanner")) {
    button.addEventListener("click", stopBarcodeScanner);
  }
  window.addEventListener("pagehide", stopBarcodeScanner);
  window.addEventListener("online", setConnectionStatus);
  window.addEventListener("offline", setConnectionStatus);
  setConnectionStatus();
  initializeInstallPrompt();
  registerServiceWorker();
  restoreSession();
}

initialize();
