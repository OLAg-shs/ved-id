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
  const baseCanonical = normalizeRole(baseRole);
  if (canonical === baseCanonical) return true;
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
      && roleInheritsFrom(currentUser.role, "police_field_officer")
      && !roleInheritsFrom(currentUser.role, "police_verifier")
      && !roleInheritsFrom(currentUser.role, "police_auditor")
      && !roleInheritsFrom(currentUser.role, "police_department_head");
  }
  if (name === "fda") {
    return currentUser.division === "fda"
      && roleInheritsFrom(currentUser.role, "fda_field_staff")
      && !roleInheritsFrom(currentUser.role, "fda_verifier")
      && !roleInheritsFrom(currentUser.role, "fda_auditor")
      && !roleInheritsFrom(currentUser.role, "fda_department_head");
  }
  if (name === "registry") return Boolean(currentUser);
  if (name === "head-office") {
    return roleInheritsFrom(currentUser.role, `${currentUser.agency}_head`)
      || roleInheritsFrom(currentUser.role, `${currentUser.agency}_auditor`);
  }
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
  if (name === "registry" && currentUser) {
    loadDashboard();
    loadMyRegistry();
    loadPendingRegistry();
    loadOrganizationOverview();
    if (isHeadUser()) loadAiConfig();
  }
}

function isAgencyReviewer(user = currentUser) {
  if (!user) return false;
  return ["police_verifier", "police_head", "fda_verifier", "fda_head"].some(
    (role) => roleInheritsFrom(user.role, role)
  );
}

function isDepartmentStaff(user = currentUser) {
  if (!user || !user.agency) return false;
  const base = user.agency === "police" ? "police_field_officer" : "fda_field_staff";
  return roleInheritsFrom(user.role, base)
    || roleInheritsFrom(user.role, `${user.agency}_verifier`)
    || roleInheritsFrom(user.role, `${user.agency}_auditor`);
}

function isHeadUser(user = currentUser) {
  if (!user || !user.agency) return false;
  return roleInheritsFrom(user.role, `${user.agency}_head`);
}

function canCreateRecords(user = currentUser) {
  if (!user || !user.agency) return false;
  const base = user.agency === "police" ? "police_field_officer" : "fda_field_staff";
  return roleInheritsFrom(user.role, base);
}

function canApproveRecords(user = currentUser) {
  if (!user || !user.agency) return false;
  return isHeadUser(user) || roleInheritsFrom(user.role, `${user.agency}_verifier`);
}

function canViewAllUsers(user = currentUser) {
  return isHeadUser(user);
}

function availableAiInsights() {
  if (!currentUser || !currentUser.agency) return [];
  const options = [];
  if (currentUser.agency === "fda" && (canCreateRecords() || canApproveRecords() || roleInheritsFrom(currentUser.role, `${currentUser.agency}_auditor`))) {
    options.push({ value: "fda_product_compliance", label: "FDA product compliance summary" });
  }
  if (currentUser.agency === "police" && (canCreateRecords() || canApproveRecords() || roleInheritsFrom(currentUser.role, `${currentUser.agency}_auditor`))) {
    options.push({ value: "police_alert_summary", label: "Police alert and caution summary" });
  }
  if (canViewAllUsers()) {
    options.push({ value: "head_deployment_heatmap", label: "Department deployment heat map" });
    options.push({ value: "head_staffing_summary", label: "Department staffing summary" });
  }
  return options;
}

function populateAiInsightOptions() {
  const select = $("#aiInsightType");
  if (!select) return;
  const options = availableAiInsights();
  select.innerHTML = options.map((option) => `<option value="${escapeHtml(option.value)}">${escapeHtml(option.label)}</option>`).join("");
  if (!options.length) select.innerHTML = "<option value=\"\">No AI insights available</option>";
}

function applyPermissionUI() {
  const createPanel = $("#registryCreatePanel");
  if (createPanel) createPanel.hidden = !canCreateRecords();
  const reviewPanel = $("#registryReviewPanel");
  if (reviewPanel) reviewPanel.hidden = !canApproveRecords();
  const overviewPanel = $("#overviewPanel");
  if (overviewPanel) overviewPanel.hidden = !canViewAllUsers();
  const aiPanel = $("#aiInsightsPanel");
  if (aiPanel) aiPanel.hidden = availableAiInsights().length === 0;
  const aiConfigPanel = $("#aiConfigPanel");
  if (aiConfigPanel) aiConfigPanel.hidden = !isHeadUser();
  const mapPanel = $("#mapPanel");
  if (mapPanel) {
    const canMap = canViewAllUsers() || isAgencyReviewer() || roleInheritsFrom(currentUser?.role || "", `${currentUser?.agency}_regional_supervisor`) || roleInheritsFrom(currentUser?.role || "", `${currentUser?.agency}_supervisor`);
    mapPanel.hidden = !canMap;
  }
  populateAiInsightOptions();
  const inviteArticle = $("#staffInviteForm")?.closest("article");
  if (inviteArticle) inviteArticle.hidden = !isHeadUser();
  for (const node of document.querySelectorAll(".staff-deployment-form, .staff-remove")) {
    node.hidden = !isHeadUser();
  }
  const kindSelect = $("#registryKind");
  if (kindSelect && currentUser?.agency === "police") {
    for (const option of kindSelect.options) {
      if (option.value === "product") option.hidden = true;
    }
  }
  if (kindSelect && currentUser?.agency === "fda") {
    for (const option of kindSelect.options) {
      if (option.value !== "product") option.hidden = true;
    }
    if (kindSelect.value !== "product") kindSelect.value = "product";
  }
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
    if (signedIn && button.dataset.view === "home") {
      button.hidden = true;
    } else {
      button.hidden = !canAccessView(button.dataset.view);
    }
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
    applyPermissionUI();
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
    ? "VED-ID · POLICE WORKSPACE"
    : "VED-ID · FDA WORKSPACE";
  $("#authStoryTitle").textContent = division === "police"
    ? "Public safety starts with verified information."
    : "Product safety starts with clear information.";
  $("#authStoryBody").textContent = division === "police"
    ? "A dedicated sign-in for the Police workspace, with staff tools kept locked until the required review is complete."
    : "A dedicated sign-in for the FDA workspace, with public product tools separate from staff review permissions.";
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
    ? "New Police accounts do not unlock Police tools. A department verifier must confirm eligibility, then a different department head must approve access."
    : "FDA accounts can use the public product tools. FDA staff review access is separate and requires department verification and approval.";
  showAuthMode(mode);
  changeView("access");
}

async function restoreSession() {
  try {
    const result = await apiRequest("/api/auth/me");
    currentUser = result.user;
    csrfToken = result.csrf_token;
    applyAuthState();
    shareLocation();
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
    shareLocation();
    const isPublic = currentUser.role === "public";
    const fieldBase = currentUser.agency === "police" ? "police_field_officer" : "fda_field_staff";
    const isFieldStaff = !isPublic && roleInheritsFrom(currentUser.role, fieldBase)
      && !roleInheritsFrom(currentUser.role, `${currentUser.agency}_verifier`)
      && !roleInheritsFrom(currentUser.role, `${currentUser.agency}_auditor`)
      && !roleInheritsFrom(currentUser.role, `${currentUser.agency}_department_head`);
    let landing = "registry";
    if (isPublic) landing = selectedDivision === "police" ? "access" : "home";
    else if (isFieldStaff) landing = selectedDivision === "police" ? "police" : "fda";
    changeView(landing);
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
      directory.innerHTML = staff.map((member) => {
        const initials = (member.display_name || "?").split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
        return `
        <article class="staff-card">
          <div class="staff-card-heading">
            <div class="staff-avatar">${escapeHtml(initials)}</div>
            <div><strong>${escapeHtml(member.display_name)}</strong><span>${escapeHtml(member.role.replaceAll("_", " "))}</span><small>${escapeHtml(member.email)}</small></div>
          </div>
          ${isHeadUser() ? `<form class="staff-deployment-form" data-staff-profile="${escapeHtml(member.id)}">
            <label>Deployment / unit<input name="deployment" maxlength="80" value="${escapeHtml(member.deployment)}" placeholder="e.g. Central station · Unit 4" title="Where this staff member is assigned. Shows on the heat map."></label>
            <button class="button button-secondary" type="submit" title="Save deployment label for this staff member">Save</button>
          </form>` : ""}
          ${isHeadUser() && member.id !== currentUser.id ? `<button class="text-button staff-remove" type="button" data-remove-staff="${escapeHtml(member.id)}" title="Remove this person's department access">Remove access</button>` : ""}
        </article>`;
      }).join("");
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
    showToast("Deployment updated.");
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
        return `<article class="message-card ${sent ? "sent" : "received"}"><div><strong>${direction} ${escapeHtml(peer)}</strong><span>${escapeHtml(message.created_at)}</span></div><p>${escapeHtml(message.body)}</p></article>`;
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
    root.innerHTML = `<div class="not-found"><strong>No matching vehicle record.</strong><br>Only approved registry records are shown. Check the plate or ask a supervisor to review the record.</div>`;
    return;
  }
  const d = record.details || {};
  const regStatus = d.registration_status || "Not recorded";
  const flagClass = /valid|registered/i.test(regStatus) ? "product-status-good" : "product-status-warn";
  const vehicle = [d.year, d.make, d.model].filter(Boolean).join(" ") || "Not recorded";
  root.innerHTML = `
    <div class="record-result">
      <div class="record-result-head"><strong>${escapeHtml(record.title)}</strong><span>Approved record</span></div>
      <div class="result-grid">
        <div class="result-field"><small>Record ID</small><strong>${escapeHtml(record.identifier)}</strong></div>
        <div class="result-field"><small>Registration record</small><strong class="${flagClass}">${escapeHtml(regStatus)}</strong></div>
        <div class="result-field"><small>Vehicle</small><strong>${escapeHtml(vehicle)}</strong></div>
        <div class="result-field"><small>Colour</small><strong>${escapeHtml(d.colour || "Not recorded")}</strong></div>
        <div class="result-field"><small>Owner reference</small><strong>${escapeHtml(d.owner_ref || "Not recorded")}</strong></div>
        <div class="result-field"><small>Owner name</small><strong>${escapeHtml(d.owner_name || "Not recorded")}</strong></div>
        <div class="result-field"><small>Registration expiry</small><strong>${escapeHtml(formatDate(d.registration_expiry))}</strong></div>
        ${d.alert_level && d.alert_level !== "none" ? `<div class="result-field"><small>Alert level</small><strong class="product-status-bad">${escapeHtml(d.alert_level)}</strong></div>` : ""}
        ${d.alert_notes ? `<div class="result-field"><small>Alert notes</small><strong>${escapeHtml(d.alert_notes)}</strong></div>` : ""}
      </div>
      <div class="record-result-actions"><button class="button button-secondary" type="button" data-start-vehicle-report="${escapeHtml(record.title)}">Start observation</button></div>
      <p class="record-disclaimer">Approved internal VED-ID record. This is not an official Police, DVLA, or stolen-vehicle database result.</p>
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
    const result = await apiRequest(`/api/registry/search?kind=vehicle&q=${encodeURIComponent(value)}`);
    renderVehicleRecord(result.record);
  } catch (error) {
    $("#vehicleResult").textContent = error.message;
  }
}

function renderProductRecord(record) {
  const root = $("#productResult");
  if (!record) {
    root.innerHTML = `<div class="not-found"><strong>No matching product record.</strong><br>Only approved registry records are shown. Check the package and contact Ghana FDA through its official channels.</div>`;
    return;
  }
  const d = record.details || {};
  const days = daysUntil(d.expiry);
  const dateText = days == null
    ? "Expiry date could not be read."
    : days < 0
      ? `Expired ${Math.abs(days)} day${Math.abs(days) === 1 ? "" : "s"} ago`
      : days === 0
        ? "Expiry date is today"
        : `${days} day${days === 1 ? "" : "s"} remaining`;
  const statusClass = days != null && days < 0
    ? "product-status-bad"
    : days != null && days <= 30
      ? "product-status-warn"
      : "product-status-good";
  root.innerHTML = `
    <div class="record-result">
      <div class="record-result-head product-result-head"><strong>${escapeHtml(record.title)}</strong><span>Approved record</span></div>
      <div class="result-grid">
        <div class="result-field"><small>Code / barcode</small><strong>${escapeHtml(record.identifier)}</strong></div>
        <div class="result-field"><small>Category</small><strong>${escapeHtml(d.category || "Not recorded")}</strong></div>
        <div class="result-field"><small>Company</small><strong>${escapeHtml(d.company || "Not recorded")}</strong></div>
        <div class="result-field"><small>Registration</small><strong>${escapeHtml(d.registration_no || "Not recorded")}</strong></div>
        <div class="result-field"><small>Manufactured</small><strong>${escapeHtml(formatDate(d.manufacture))}</strong></div>
        <div class="result-field"><small>Expiry date</small><strong>${escapeHtml(formatDate(d.expiry))}</strong></div>
        <div class="result-field"><small>Batch</small><strong>${escapeHtml(d.batch || "Not recorded")}</strong></div>
      </div>
      <div class="date-callout ${statusClass}"><strong>${escapeHtml(dateText)}</strong><span>Calculated from this device's date; check the label on the actual pack.</span></div>
      <p class="record-disclaimer">Approved internal VED-ID record. A barcode can be copied or counterfeited; a scan alone does not verify authenticity or FDA registration.</p>
    </div>`;
}

async function handleProductSearch(value) {
  try {
    const result = await apiRequest(`/api/registry/search?kind=product&q=${encodeURIComponent(value)}`);
    renderProductRecord(result.record);
  } catch (error) {
    $("#productResult").textContent = error.message;
  }
}

async function handleDriverCheck(event) {
  if (event) event.preventDefault();
  const plate = $("#checkPlate").value.trim();
  const license = $("#checkLicense").value.trim();
  const root = $("#checkResult");
  if (!plate && !license) {
    root.textContent = "Enter a vehicle plate or a licence number.";
    return;
  }
  root.textContent = "Checking approved records…";
  try {
    const result = await apiRequest("/api/registry/check", {
      method: "POST",
      body: { plate, presented_license: license || null }
    });
    renderDriverCheck(result);
  } catch (error) {
    root.textContent = error.message;
  }
}

function renderDriverCheck(result) {
  const root = $("#checkResult");
  const vehicle = result.vehicle;
  const owner = result.owner;
  const presented = result.presented_driver;
  const alerts = result.alerts || [];
  const match = result.plate_matches_presented;
  const matchText = match === true
    ? "Match: presented licence matches the registered owner."
    : match === false
      ? "Mismatch: presented licence does not match the registered owner."
      : (presented ? "Could not confirm the match." : "No driver licence presented for comparison.");
  const matchClass = match === true ? "product-status-good" : match === false ? "product-status-bad" : "product-status-warn";
  const vehicleHtml = vehicle
    ? `<div class="result-grid">
        <div class="result-field"><small>Plate</small><strong>${escapeHtml(vehicle.title)}</strong></div>
        <div class="result-field"><small>Record ID</small><strong>${escapeHtml(vehicle.identifier)}</strong></div>
        <div class="result-field"><small>Vehicle</small><strong>${escapeHtml([vehicle.details?.year, vehicle.details?.make, vehicle.details?.model].filter(Boolean).join(" ") || "Not recorded")}</strong></div>
        <div class="result-field"><small>Registration</small><strong>${escapeHtml(vehicle.details?.registration_status || "Not recorded")}</strong></div>
        <div class="result-field"><small>Owner reference</small><strong>${escapeHtml(vehicle.details?.owner_ref || "Not recorded")}</strong></div>
        <div class="result-field"><small>Owner name</small><strong>${escapeHtml(vehicle.details?.owner_name || (owner ? owner.title : "Not recorded"))}</strong></div>
      </div>`
    : `<p class="empty-queue">No approved vehicle record for this plate.</p>`;
  const presentedHtml = presented
    ? `<div class="result-grid">
        <div class="result-field"><small>Presented driver</small><strong>${escapeHtml(presented.title)}</strong></div>
        <div class="result-field"><small>ID / licence number</small><strong>${escapeHtml(presented.details?.id_number || presented.identifier)}</strong></div>
        <div class="result-field"><small>Licence number</small><strong>${escapeHtml(presented.details?.licence_no || "Not recorded")}</strong></div>
        <div class="result-field"><small>Licence type</small><strong>${escapeHtml(presented.details?.licence_type || "Not recorded")}</strong></div>
        <div class="result-field"><small>Licence expiry</small><strong>${escapeHtml(formatDate(presented.details?.licence_expiry))}</strong></div>
      </div>`
    : (license ? `<p class="empty-queue">No approved person record for the presented licence.</p>` : "");
  const alertsHtml = alerts.length
    ? alerts.map((alert) => `<article class="queue-item"><strong class="product-status-bad">Alert: ${escapeHtml(alert.level.toUpperCase())}</strong><span>${escapeHtml(alert.title)}</span><p>${escapeHtml(alert.notes || "Recorded caution or offence on file.")}</p></article>`).join("")
    : `<p class="empty-queue">No recorded caution or offence on file.</p>`;
  const ownerAlert = owner && (owner.details?.alert_level && owner.details.alert_level !== "none")
    ? `<p class="record-disclaimer"><strong>Owner alert:</strong> ${escapeHtml(owner.details.alert_level)} — ${escapeHtml(owner.details.alert_notes || "")}</p>`
    : "";
  root.innerHTML = `
    <div class="record-result">
      <div class="record-result-head"><strong>${escapeHtml(result.summary)}</strong><span>Approved records only</span></div>
      <div class="date-callout ${matchClass}"><strong>${escapeHtml(matchText)}</strong><span>Compare the presented document with the registered owner before any action.</span></div>
      <h3>Vehicle</h3>
      ${vehicleHtml}
      ${presented ? `<h3>Presented driver</h3>${presentedHtml}` : ""}
      <h3>Alerts and offences</h3>
      ${alertsHtml}
      ${ownerAlert}
      <p class="record-disclaimer">VED-ID stores only approved registry records. It is not an official Police, DVLA, or criminal database. Treat alerts as prompts for verification, not findings of guilt.</p>
    </div>`;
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
    && roleInheritsFrom(currentUser.role, `${agency}_head`);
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

async function startBarcodeScanner(kind, targetInputId) {
  stopBarcodeScanner();
  const isVehicle = kind === "vehicle";
  const panel = targetInputId
    ? $("#vehicleScannerPanel")
    : (isVehicle ? $("#vehicleScannerPanel") : $("#productScannerPanel"));
  const video = targetInputId
    ? $("#vehicleScannerVideo")
    : (isVehicle ? $("#vehicleScannerVideo") : $("#productScannerVideo"));
  const status = targetInputId
    ? $("#vehicleScannerStatus")
    : (isVehicle ? $("#vehicleScannerStatus") : $("#productScannerStatus"));
  const input = targetInputId ? $(`#${targetInputId}`) : (isVehicle ? $("#vehicleQuery") : $("#productQuery"));
  const form = (!targetInputId && isVehicle) ? $("#vehicleSearchForm") : ((!targetInputId && kind === "product") ? $("#productSearchForm") : null);
  if (!("BarcodeDetector" in window)) {
    status.textContent = "Barcode scanning is not supported in this browser. Type the plate or code above.";
    panel.hidden = false;
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    status.textContent = "Camera is unavailable here. Type the plate or code above.";
    panel.hidden = false;
    return;
  }
  try {
    const supported = await BarcodeDetector.getSupportedFormats();
    const wanted = ["qr_code", "code_128", "code_39", "code_93", "ean_13", "ean_8", "upc_a", "upc_e", "pdf417", "data_matrix", "aztec"];
    const formats = wanted.filter((format) => supported.includes(format));
    const detector = formats.length ? new BarcodeDetector({ formats }) : new BarcodeDetector();
    cameraStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false
    });
    video.srcObject = cameraStream;
    panel.hidden = false;
    status.textContent = "Point the camera at the QR code or barcode on the plate, document or pack. No image is uploaded.";
    await video.play();
    const detect = async () => {
      if (!cameraStream) return;
      try {
        const codes = await detector.detect(video);
        if (codes.length && codes[0].rawValue) {
          input.value = codes[0].rawValue.trim();
          stopBarcodeScanner();
          const confirmed = window.confirm(`Scanned value:\n${input.value}\n\nIs this correct? Press OK to use it, or Cancel to edit it.`);
          if (confirmed && form) {
            form.requestSubmit();
            return;
          }
          input.focus();
          return;
        }
      } catch {
        status.textContent = "Could not read the code. Try brighter light or type the code.";
      }
      scanFrame = window.requestAnimationFrame(detect);
    };
    scanFrame = window.requestAnimationFrame(detect);
  } catch (error) {
    status.textContent = error.name === "NotAllowedError"
      ? "Camera permission was denied. Type the plate or code above."
      : "Could not start camera scanning. Type the plate or code above.";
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

const REGISTRY_FIELDS = {
  vehicle: [
    ["plate", "Registration plate", true],
    ["record_id", "Record ID (optional)", false],
    ["make", "Make", false],
    ["model", "Model", false],
    ["year", "Year", false],
    ["colour", "Colour", false],
    ["registration_status", "Registration status", false],
    ["owner_ref", "Owner ID / licence reference", false],
    ["owner_name", "Owner name", false],
    ["registration_expiry", "Registration expiry", false],
    ["alert_level", "Alert level (none/watch/wanted/stolen)", false],
    ["alert_notes", "Alert or offence notes", false]
  ],
  product: [
    ["name", "Product name", true],
    ["barcode", "Barcode / code", false],
    ["category", "Category", false],
    ["company", "Company", false],
    ["registration_no", "Registration number", false],
    ["manufacture", "Manufactured date", false],
    ["expiry", "Expiry date", false],
    ["batch", "Batch number", false]
  ],
  person: [
    ["full_name", "Full name", true],
    ["id_number", "ID / licence number", true],
    ["phone", "Phone", false],
    ["address", "Address", false],
    ["licence_no", "Licence number", false],
    ["licence_type", "Licence type", false],
    ["licence_expiry", "Licence expiry", false],
    ["linked_plate", "Linked vehicle plate", false],
    ["alert_level", "Alert level (none/watch/wanted)", false],
    ["alert_notes", "Offence or caution notes", false]
  ]
};

function renderRegistryFields() {
  const kindSelect = $("#registryKind");
  const container = $("#registryFields");
  if (!kindSelect || !container) return;
  const fields = REGISTRY_FIELDS[kindSelect.value] || [];
  container.innerHTML = fields.map(([name, label, required]) => `
    <label>${escapeHtml(label)}<input name="${escapeHtml(name)}" ${required ? "required" : ""} maxlength="160"></label>
  `).join("");
}

async function submitRegistryForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const kind = $("#registryKind").value;
  const formData = new FormData(form);
  const data = {};
  for (const [name] of REGISTRY_FIELDS[kind] || []) {
    const value = String(formData.get(name) || "").trim();
    if (value) data[name] = limitText(value, 160);
  }
  const status = $("#registryStatus");
  status.textContent = "Submitting record for approval…";
  try {
    await apiRequest("/api/registry", { method: "POST", body: { kind, data } });
    form.reset();
    renderRegistryFields();
    status.textContent = "Record submitted. It appears in search after a verifier or department head approves it.";
    showToast("Registry record submitted for approval.");
    await Promise.all([loadMyRegistry(), loadPendingRegistry()]);
  } catch (error) {
    status.textContent = error.message;
  }
}

async function loadMyRegistry() {
  const list = $("#myRegistryList");
  if (!list || !currentUser?.agency) return;
  try {
    const records = await apiRequest("/api/registry/mine");
    list.innerHTML = records.length
      ? records.map((record) => `<article class="queue-item"><strong>${escapeHtml(record.title)}</strong><span>${escapeHtml(record.kind.toUpperCase())} · ${escapeHtml(record.identifier)} · ${escapeHtml(record.status)}</span><small>${escapeHtml(safeLocalTimestamp(record.created_at))}</small>${record.review_note ? `<p>${escapeHtml(record.review_note)}</p>` : ""}</article>`).join("")
      : `<p class="empty-queue">No submissions yet.</p>`;
  } catch (error) {
    list.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

async function loadPendingRegistry() {
  const list = $("#registryPendingQueue");
  if (!list || !canApproveRecords()) return;
  try {
    const records = await apiRequest("/api/registry/pending");
    list.innerHTML = records.length
      ? records.map((record) => `<article class="review-item"><strong>${escapeHtml(record.title)}</strong><span>${escapeHtml(record.kind.toUpperCase())} · ${escapeHtml(record.identifier)}</span><small>${escapeHtml(record.agency.toUpperCase())} · Submitted ${escapeHtml(safeLocalTimestamp(record.created_at))}</small><div class="review-actions"><button type="button" data-record-action="approve" data-record="${escapeHtml(record.id)}">Approve</button><button type="button" data-record-action="reject" data-record="${escapeHtml(record.id)}">Reject</button></div></article>`).join("")
      : `<p class="empty-queue">No pending registry records.</p>`;
  } catch (error) {
    list.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

async function reviewRegistryRecord(event) {
  const button = event.target.closest("button[data-record-action][data-record]");
  if (!button) return;
  const action = button.dataset.recordAction;
  const recordId = button.dataset.record;
  if (action === "approve" && !window.confirm("Approve this record and publish it to search?")) return;
  if (action === "reject" && !window.confirm("Reject this record?")) return;
  button.disabled = true;
  try {
    await apiRequest(`/api/registry/${encodeURIComponent(recordId)}/${action}`, { method: "POST", body: {} });
    await Promise.all([loadPendingRegistry(), loadMyRegistry()]);
    showToast(action === "approve" ? "Record approved." : "Record rejected.");
  } catch (error) {
    showToast(error.message);
    button.disabled = false;
  }
}

async function loadOrganizationOverview() {
  if (!canViewAllUsers()) return;
  const stats = $("#overviewStats");
  const heat = $("#overviewHeatMap");
  if (!stats || !heat) return;
  try {
    const overview = await apiRequest("/api/overview");
    stats.innerHTML = `
      <div class="result-field"><small>Total accounts</small><strong>${overview.total_users}</strong></div>
      <div class="result-field"><small>Police accounts</small><strong>${overview.by_agency.police}</strong></div>
      <div class="result-field"><small>FDA accounts</small><strong>${overview.by_agency.fda}</strong></div>
      <div class="result-field"><small>Pending records</small><strong>${overview.pending_registry_records}</strong></div>
      <div class="result-field"><small>Pending access requests</small><strong>${overview.pending_access_requests}</strong></div>
      <div class="result-field"><small>Police reports</small><strong>${overview.reports_by_agency.police || 0}</strong></div>
      <div class="result-field"><small>FDA concerns</small><strong>${overview.reports_by_agency.fda || 0}</strong></div>
    `;
    const roles = Object.entries(overview.by_role).sort((a, b) => b[1] - a[1]);
    const roleHtml = roles.length
      ? `<article class="queue-item"><strong>Role breakdown</strong><span>${roles.map(([role, count]) => `${escapeHtml(role.replaceAll("_", " "))}: ${count}`).join(" · ")}</span></article>`
      : "";
    const heatHtml = overview.heat_map.length
      ? overview.heat_map.map((cell) => `<article class="queue-item"><strong>${escapeHtml(cell.deployment)}</strong><span>${cell.total} staff member${cell.total === 1 ? "" : "s"}</span><div class="heat-bar"><span style="width:${Math.max(6, Math.round(cell.intensity * 100))}%"></span></div></article>`).join("")
      : `<p class="empty-queue">No deployment labels have been set.</p>`;
    heat.innerHTML = roleHtml + heatHtml;
  } catch (error) {
    stats.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

async function runAiInsight(event) {
  if (event) event.preventDefault();
  const select = $("#aiInsightType");
  const status = $("#aiInsightStatus");
  const statsBox = $("#aiInsightStats");
  const resultBox = $("#aiInsightResult");
  if (!select || !select.value) {
    if (status) status.textContent = "Choose an insight type.";
    return;
  }
  if (status) status.textContent = "Generating summary…";
  if (statsBox) statsBox.innerHTML = "";
  if (resultBox) resultBox.innerHTML = "<p class=\"empty-queue\">Generating…</p>";
  try {
    const response = await apiRequest("/api/ai/insights", {
      method: "POST",
      body: { insight: select.value }
    });
    if (statsBox && response.stats) {
      const entries = Object.entries(response.stats);
      statsBox.innerHTML = entries.map(([key, value]) => {
        if (value && typeof value === "object" && !Array.isArray(value)) {
          return `<div class="result-field"><small>${escapeHtml(key.replaceAll("_", " "))}</small><strong>${escapeHtml(JSON.stringify(value))}</strong></div>`;
        }
        return `<div class="result-field"><small>${escapeHtml(key.replaceAll("_", " "))}</small><strong>${escapeHtml(String(value))}</strong></div>`;
      }).join("");
    }
    if (resultBox) {
      const narrative = response.narrative
        ? `<article class="queue-item"><strong>${escapeHtml(response.insight.replaceAll("_", " "))}</strong><pre class="ai-narrative">${escapeHtml(response.narrative)}</pre><span class="empty-queue">${escapeHtml(response.disclaimer)}${response.model ? ` · Model: ${escapeHtml(response.model)}` : ""}</span></article>`
        : `<p class="empty-queue">${escapeHtml(response.error || "No summary available.")}</p>`;
      resultBox.innerHTML = narrative;
    }
    if (status) status.textContent = response.ai_available ? "Summary ready." : "AI is not configured on the server; showing available data only.";
  } catch (error) {
    if (status) status.textContent = error.message;
    if (resultBox) resultBox.innerHTML = `<p class="empty-queue">${escapeHtml(error.message)}</p>`;
  }
}

async function runAssistant(event) {
  if (event) event.preventDefault();
  const input = $("#assistantInput");
  const chat = $("#assistantChat");
  if (!input || !chat) return;
  const question = input.value.trim();
  if (!question) return;
  input.value = "";
  chat.insertAdjacentHTML("beforeend", `<div class="assistant-msg user"><span class="assistant-label">You</span>${escapeHtml(question)}</div>`);
  chat.insertAdjacentHTML("beforeend", `<div class="assistant-msg bot" id="assistantPending"><span class="assistant-label">Assistant</span>Thinking…</div>`);
  chat.scrollTop = chat.scrollHeight;
  try {
    const response = await apiRequest("/api/ai/assist", { method: "POST", body: { question } });
    const pending = $("#assistantPending");
    if (pending) pending.remove();
    const text = response.answer || response.error || "No answer.";
    const model = response.model ? ` · ${escapeHtml(response.model)}` : "";
    chat.insertAdjacentHTML("beforeend", `<div class="assistant-msg bot"><span class="assistant-label">Assistant${model}</span>${escapeHtml(text)}</div>`);
  } catch (error) {
    const pending = $("#assistantPending");
    if (pending) pending.remove();
    chat.insertAdjacentHTML("beforeend", `<div class="assistant-msg bot"><span class="assistant-label">Assistant</span>${escapeHtml(error.message)}</div>`);
  }
  chat.scrollTop = chat.scrollHeight;
}

async function loadAiConfig() {
  if (!isHeadUser()) return;
  const status = $("#aiConfigStatus");
  const summary = $("#aiConfigSummary");
  try {
    const data = await apiRequest("/api/settings/ai");
    if (summary) {
      summary.innerHTML = `
        <div class="result-field"><small>Source</small><strong>${escapeHtml(data.source || "")}</strong></div>
        <div class="result-field"><small>Base URL</small><strong>${escapeHtml(data.base_url || "(not set)")}</strong></div>
        <div class="result-field"><small>Model</small><strong>${escapeHtml(data.model || "auto")}</strong></div>
        <div class="result-field"><small>API key</small><strong>${escapeHtml(data.has_key ? (data.key_preview || "****") : "(not set)")}</strong></div>
      `;
    }
    const urlInput = $("#aiConfigBaseUrl");
    const modelInput = $("#aiConfigModel");
    if (urlInput && data.base_url) urlInput.value = data.base_url;
    if (modelInput && data.model) modelInput.value = data.model;
  } catch (error) {
    if (status) status.textContent = error.message;
  }
}

async function saveAiConfig(event) {
  if (event) event.preventDefault();
  const status = $("#aiConfigStatus");
  if (status) status.textContent = "Saving…";
  try {
    const response = await apiRequest("/api/settings/ai", {
      method: "POST",
      body: {
        base_url: $("#aiConfigBaseUrl")?.value?.trim() || "",
        api_key: $("#aiConfigApiKey")?.value?.trim() || "",
        model: $("#aiConfigModel")?.value?.trim() || ""
      }
    });
    const keyInput = $("#aiConfigApiKey");
    if (keyInput) keyInput.value = "";
    if (status) status.textContent = "AI settings saved.";
    await loadAiConfig();
  } catch (error) {
    if (status) status.textContent = error.message;
  }
}

async function clearAiConfig() {
  const status = $("#aiConfigStatus");
  if (status) status.textContent = "Clearing…";
  try {
    await apiRequest("/api/settings/ai/clear", { method: "POST", body: {} });
    const urlInput = $("#aiConfigBaseUrl");
    const keyInput = $("#aiConfigApiKey");
    const modelInput = $("#aiConfigModel");
    if (urlInput) urlInput.value = "";
    if (keyInput) keyInput.value = "";
    if (modelInput) modelInput.value = "";
    if (status) status.textContent = "Stored AI settings cleared.";
    await loadAiConfig();
  } catch (error) {
    if (status) status.textContent = error.message;
  }
}

function renderDashboardVisuals(dashboard) {
  if (!currentUser) return;
  const role = currentUser.role;
  const agency = currentUser.agency === "police" ? "Police" : currentUser.agency === "fda" ? "FDA" : "Public";
  const roleLabel = String(dashboard.role_label || role).replace(/_/g, " ");
  const greeting = $("#dashGreeting");
  const subtitle = $("#dashSubtitle");
  const chip = $("#dashRoleChip");
  if (greeting) greeting.textContent = `Hello, ${currentUser.display_name || roleLabel}`;
  if (subtitle) subtitle.textContent = `${roleLabel} · ${agency} division`;
  if (chip) chip.innerHTML = `${iconSvg(agency === "Police" ? "shield" : agency === "FDA" ? "pill" : "user")}<span>${escapeHtml(roleLabel)}</span>`;

  const isHead = canViewAllUsers();
  const isReviewer = isAgencyReviewer();
  const fieldBase = currentUser.agency === "police" ? "police_field_officer" : "fda_field_staff";
  const isField = roleInheritsFrom(role, fieldBase) && !isHead && !isReviewer && !roleInheritsFrom(role, `${currentUser.agency}_auditor`);

  // Quick actions (visual tiles)
  const actions = [];
  const addAction = (icon, label, fn, cls) => actions.push({ icon, label, fn, cls });
  if (isField) addAction(currentUser.agency === "police" ? "shield" : "pill", "Tools", () => changeView(currentUser.agency === "police" ? "police" : "fda"));
  if (canCreateRecords()) addAction("plus", "Create", () => openDrawer("registryCreatePanel", "New registry entry"));
  if (canApproveRecords()) addAction("check", "Approve", () => openDrawer("registryReviewPanel", "Pending records"));
  if (isHead) addAction("users", "Team", () => changeView("head-office"));
  if (isHead) addAction("pin", "Map", () => { const m = $("#mapPanel"); if (m) m.scrollIntoView({ behavior: "smooth", block: "start" }); }, "gold");
  if (isHead) addAction("chart", "Overview", () => openDrawer("overviewPanel", "Organization overview"));
  if (availableAiInsights().length) addAction("bot", "AI", () => openDrawer("aiInsightsPanel", "AI insights"), "gold");
  if (isDepartmentStaff()) addAction("chat", "Messages", () => changeView("messages"));
  addAction("folder", "Records", () => openDrawer("mySubmissionsPanel", "My submissions"));
  addAction("user", "Account", () => changeView("access"));
  const actionBox = $("#dashActions");
  if (actionBox) {
    actionBox.innerHTML = actions.map((a, i) => `<button class="action-tile ${a.cls || ""}" type="button" data-action="${i}"><span class="action-icon">${iconSvg(a.icon)}</span><span>${escapeHtml(a.label)}</span></button>`).join("");
    actionBox.querySelectorAll("[data-action]").forEach((btn) => {
      btn.addEventListener("click", () => { const a = actions[Number(btn.dataset.action)]; if (a && a.fn) a.fn(); });
    });
  }

  // KPIs (show skeleton, then load live counts)
  const kpiBoxEarly = $("#dashKpis");
  if (kpiBoxEarly) {
    kpiBoxEarly.innerHTML = Array.from({ length: 4 }).map(() => `<div class="kpi-skel"><div class="skeleton s-icon"></div><div class="s-lines"><div class="skeleton s-line1"></div><div class="skeleton s-line2"></div></div></div>`).join("");
  }
  (async () => {
    let pendingRecords = 0, pendingAccess = 0, myRecords = 0, totalStaff = 0, located = 0, reports = 0;
    try {
      if (canApproveRecords()) { const p = await apiRequest("/api/registry/pending"); pendingRecords = Array.isArray(p) ? p.length : 0; }
    } catch {}
    try { const m = await apiRequest("/api/registry/mine"); myRecords = Array.isArray(m) ? m.length : 0; } catch {}
    try {
      if (isReviewer) { const r = await apiRequest("/api/access-requests"); pendingAccess = Array.isArray(r) ? r.filter((x) => x.status === "pending_verification" || x.status === "verified").length : 0; }
    } catch {}
    try {
      if (isHead) {
        const o = await apiRequest("/api/overview");
        totalStaff = o?.stats?.total_accounts ?? 0;
        reports = o?.stats?.police_reports ?? 0;
        pendingRecords = o?.stats?.pending_registry_records ?? pendingRecords;
        pendingAccess = o?.stats?.pending_access_requests ?? pendingAccess;
      }
    } catch {}
    try {
      const mapPanel = $("#mapPanel");
      if (mapPanel && !mapPanel.hidden) { const mp = await apiRequest("/api/map"); const st = mp.staff || []; located = st.filter((x) => x.latitude !== null).length; if (!totalStaff) totalStaff = st.length; }
    } catch {}

    const cards = [];
    if (isHead) {
      cards.push({ icon: "users", value: totalStaff, label: "Total staff", cls: "" });
      cards.push({ icon: "clipboard", value: pendingRecords, label: "Pending records", cls: pendingRecords ? "gold" : "" });
      cards.push({ icon: "usercheck", value: pendingAccess, label: "Access requests", cls: pendingAccess ? "gold" : "" });
      cards.push({ icon: "pin", value: located, label: "Locations shared", cls: "" });
    } else if (isReviewer) {
      cards.push({ icon: "clipboard", value: pendingRecords, label: "Pending records", cls: pendingRecords ? "gold" : "" });
      cards.push({ icon: "usercheck", value: pendingAccess, label: "Access requests", cls: pendingAccess ? "gold" : "" });
      cards.push({ icon: "folder", value: myRecords, label: "My records", cls: "" });
      cards.push({ icon: "check", value: pendingRecords ? 0 : 1, label: "Queue clear", cls: "" });
    } else {
      cards.push({ icon: "folder", value: myRecords, label: "My records", cls: "" });
      cards.push({ icon: "pin", value: located, label: "Locations shared", cls: "" });
      cards.push({ icon: "shield", value: agency, label: "Division", cls: "" });
      cards.push({ icon: "check", value: pendingRecords, label: "Pending records", cls: "" });
    }
    const kpiBox = $("#dashKpis");
    if (kpiBox) {
      kpiBox.innerHTML = cards.map((c, i) => `<div class="kpi-card ${c.cls || ""}" style="animation-delay:${i * 60}ms"><span class="kpi-icon">${iconSvg(c.icon)}</span><div class="kpi-body"><strong data-num="${escapeHtml(String(c.value))}">${escapeHtml(String(c.value))}</strong><span>${escapeHtml(c.label)}</span></div></div>`).join("");
      animateKpis(kpiBox);
    }
  })();
}


function iconSvg(name) {
  return `<svg class="ico" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}

function animateKpis(scope) {
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduce) return;
  for (const el of scope.querySelectorAll("[data-num]")) {
    const raw = el.getAttribute("data-num");
    const target = Number(raw);
    if (!Number.isFinite(target) || target === 0) continue;
    const start = performance.now();
    const dur = 650;
    const tick = (now) => {
      const t = Math.min((now - start) / dur, 1);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = String(Math.round(target * eased));
      if (t < 1) requestAnimationFrame(tick);
      else el.textContent = raw;
    };
    requestAnimationFrame(tick);
  }
}
function focusPanel(id) {
  const panel = document.getElementById(id);
  if (!panel) return;
  if (panel.hidden) panel.hidden = false;
  panel.scrollIntoView({ behavior: "smooth", block: "start" });
  panel.classList.add("flash");
  setTimeout(() => panel.classList.remove("flash"), 900);
}

let drawerOrigin = null;
function openDrawer(panelId, title) {
  const drawer = $("#dashDrawer");
  const body = $("#drawerBody");
  const panel = document.getElementById(panelId);
  if (!drawer || !body || !panel) return;
  if (title) $("#drawerTitle").textContent = title;
  drawerOrigin = panel.parentNode;
  body.appendChild(panel);
  panel.hidden = false;
  drawer.hidden = false;
  document.body.style.overflow = "hidden";
  // Lazy load data for the opened panel.
  if (panelId === "registryReviewPanel") loadPendingRegistry();
  if (panelId === "overviewPanel") loadOrganizationOverview();
  if (panelId === "mySubmissionsPanel") loadMyRegistry();
  if (panelId === "aiInsightsPanel") {
    const select = $("#aiInsightType");
    if (select && !select.options.length) {
      availableAiInsights().forEach((item) => {
        const opt = document.createElement("option");
        opt.value = item.value;
        opt.textContent = item.label;
        select.appendChild(opt);
      });
    }
  }
}
function closeDrawer() {
  const drawer = $("#dashDrawer");
  const body = $("#drawerBody");
  if (!drawer || !body) return;
  const panel = body.firstElementChild;
  if (panel && drawerOrigin) {
    drawerOrigin.appendChild(panel);
    panel.hidden = true;
  }
  drawer.hidden = true;
  document.body.style.overflow = "";
  drawerOrigin = null;
}

async function loadTasks() {
  const list = $("#tasksList");
  if (!list || !currentUser) return;
  const items = [];
  try {
    if (canApproveRecords()) {
      const pending = await apiRequest("/api/registry/pending");
      const n = Array.isArray(pending) ? pending.length : 0;
      if (n > 0) items.push({ icon: iconSvg("clipboard"), title: `${n} registry record${n === 1 ? "" : "s"} waiting for approval`, text: "Open Dashboard → Pending records to review.", cls: "warn", action: () => openDrawer("registryReviewPanel", "Pending records") });
    }
    if (isAgencyReviewer()) {
      const reqs = await apiRequest("/api/access-requests");
      const n = Array.isArray(reqs) ? reqs.filter((r) => r.status === "pending_verification" || r.status === "verified").length : 0;
      if (n > 0) items.push({ icon: iconSvg("usercheck"), title: `${n} staff access request${n === 1 ? "" : "s"} waiting`, text: "Open Team & access to review.", cls: "warn", action: () => changeView("head-office") });
    }
    if (canViewAllUsers()) {
      const overview = await apiRequest("/api/overview").catch(() => null);
      if (overview && (overview.stats?.pending_registry_records || 0) > 0) {
        // already counted above
      }
    }

    // Actionable personal tasks.
    if (currentUser.role === "public") {
      items.push({ icon: iconSvg("user"), title: "Complete your profile", text: "Open Account to finish sign-up and request staff verification.", cls: "", action: () => changeView("access") });
    }
    const fieldBase = currentUser.agency === "police" ? "police_field_officer" : "fda_field_staff";
    const isField = roleInheritsFrom(currentUser.role, fieldBase)
      && !canViewAllUsers() && !isAgencyReviewer() && !roleInheritsFrom(currentUser.role, `${currentUser.agency}_auditor`);
    if (isField) {
      items.push({ icon: iconSvg("pin"), title: "Share your location", text: "Let the deployment map show where you are assigned. You control this in your browser.", cls: "", action: shareLocation });
    }
  } catch { /* ignore */ }
  if (items.length === 0) {
    list.innerHTML = `<div class="task-card"><span class="task-icon">${iconSvg("check")}</span><div class="task-body"><strong>All caught up</strong><span>No pending tasks right now.</span></div></div>`;
  } else {
    list.innerHTML = items.map((t, i) => `
      <div class="task-card ${t.cls || ""}" data-task="${i}">
        <span class="task-icon">${t.icon}</span>
        <div class="task-body"><strong>${escapeHtml(t.title)}</strong><span>${escapeHtml(t.text)}</span></div>
        <button class="button button-secondary task-action" type="button" data-task="${i}">Open</button>
      </div>`).join("");
    list.querySelectorAll("[data-task]").forEach((btn) => {
      btn.addEventListener("click", () => { const t = items[Number(btn.dataset.task)]; if (t && t.action) t.action(); });
    });
  }
  const chat = $("#assistantChat");
  if (chat && !chat.children.length) {
    chat.insertAdjacentHTML("beforeend", `<div class="assistant-msg bot"><span class="assistant-label">Assistant</span>Hi! I can guide you around. Ask how to approve a record, create one, scan a code, or send a message.</div>`);
  }
}

async function loadMap() {
  const container = $("#mapContainer");
  const legend = $("#mapLegend");
  if (!container) return;
  try {
    const data = await apiRequest("/api/map");
    const staff = (data.staff || []).filter((s) => typeof s.latitude === "number" && typeof s.longitude === "number");
    const reports = (data.reports || []).filter((r) => typeof r.latitude === "number" && typeof r.longitude === "number");
    const scans = (data.scans || []).filter((s) => typeof s.latitude === "number" && typeof s.longitude === "number");
    const layers = window.mapLayerState || { officers: true, reports: true, scans: true };
    const map = window.GHANA_MAP;
    if (!map) { container.innerHTML = '<p class="empty-queue" style="padding:12px;">Map data is unavailable.</p>'; return; }
    const [minLon, maxLon, minLat, maxLat] = map.bbox;
    const kx = Math.cos((minLat + maxLat) / 2 * Math.PI / 180);
    const wLon = (maxLon - minLon) * kx;
    const scale = map.width / wLon;
    const projX = (lon) => (lon - minLon) * kx * scale;
    const projY = (lat) => (maxLat - lat) * scale;

    const inRing = (lon, lat, ring) => {
      let inside = false;
      for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
        const xi = ring[i][0], yi = ring[i][1];
        const xj = ring[j][0], yj = ring[j][1];
        const hit = ((yi > lat) !== (yj > lat)) && (lon < (xj - xi) * (lat - yi) / (yj - yi) + xi);
        if (hit) inside = !inside;
      }
      return inside;
    };
    const regionOf = (lon, lat) => {
      for (const r of map.regions) {
        for (const ring of r.rings) {
          if (inRing(lon, lat, ring)) return r.name;
        }
      }
      return "Other";
    };

    const counts = {};
    const byRegion = {};
    for (const s of staff) {
      const r = regionOf(s.longitude, s.latitude);
      counts[r] = (counts[r] || 0) + 1;
      (byRegion[r] = byRegion[r] || []).push(s);
    }
    const maxCount = Math.max(1, ...Object.values(counts));
    const heat = (n) => {
      if (!n) return "#e8f1ec";
      const t = n / maxCount;
      if (t < 0.25) return "#bfe0cc";
      if (t < 0.5) return "#7fc09a";
      if (t < 0.75) return "#5da97d";
      return "#d3a949";
    };

    const W = map.width, H = map.height;
    let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" style="width:100%;height:100%;display:block;">`;
    svg += `<rect width="${W}" height="${H}" fill="#f4f8f4"/>`;
    for (const r of map.regions) {
      const n = counts[r.name] || 0;
      const names = (byRegion[r.name] || []).map((x) => `${x.name} (${x.role.replace(/_/g, " ")}, ${x.agency})`).join("\n");
      const tip = `${r.name}: ${n} officer${n === 1 ? "" : "s"}` + (names ? "\n" + names : "");
      svg += `<path d="${r.d}" fill="${heat(n)}" stroke="#ffffff" stroke-width="1.5" class="map-region" role="button" aria-label="${escapeHtml(tip)}" tabindex="0"><title>${escapeHtml(tip)}</title></path>`;
    }
    for (const r of map.regions) {
      const x = projX(r.centroid[0]), y = projY(r.centroid[1]);
      const n = counts[r.name] || 0;
      svg += `<text x="${x}" y="${y}" font-size="11" fill="#2c4a3c" text-anchor="middle" pointer-events="none" style="font-weight:600;">${escapeHtml(r.name)}</text>`;
      if (n) svg += `<text x="${x}" y="${y + 13}" font-size="10" fill="#123b32" text-anchor="middle" pointer-events="none" style="font-weight:700;">${n}</text>`;
    }
    const roleColor = {police_department_head:"#123b32", police_regional_supervisor:"#1b5144", police_supervisor:"#276654", police_team_lead:"#587d9b", police_field_officer:"#5b9c77", police_verifier:"#c19643", police_auditor:"#64736c", fda_department_head:"#123b32", fda_field_staff:"#5b9c77", fda_verifier:"#c19643", fda_auditor:"#64736c"};
    if (layers.officers) {
      for (const s of staff) {
        const x = projX(s.longitude), y = projY(s.latitude);
        const color = roleColor[s.role] || "#64736c";
        const title = `${escapeHtml(s.name)} · ${escapeHtml(s.role.replace(/_/g, " "))} · ${escapeHtml(s.agency.toUpperCase())}${s.deployment ? " · " + escapeHtml(s.deployment) : ""}`;
        svg += `<circle cx="${x}" cy="${y}" r="6" fill="${color}" stroke="white" stroke-width="2"><title>${title}</title></circle>`;
      }
    }
    if (layers.reports) {
      for (const r of reports) {
        const x = projX(r.longitude), y = projY(r.latitude);
        const title = `Report: ${escapeHtml(r.subject)} · ${escapeHtml(r.status)} · ${escapeHtml(r.agency.toUpperCase())} · ${escapeHtml(r.reporter)}`;
        svg += `<rect x="${x-5}" y="${y-5}" width="10" height="10" fill="#c19643" stroke="white" stroke-width="2" rx="2"><title>${title}</title></rect>`;
      }
    }
    if (layers.scans) {
      for (const sc of scans) {
        const x = projX(sc.longitude), y = projY(sc.latitude);
        const color = sc.found ? "#5da97d" : "#9c3934";
        const title = `Scan: ${escapeHtml(sc.subject)} · ${sc.found ? "found" : "not found"} · ${escapeHtml(sc.agency.toUpperCase())} · ${escapeHtml(sc.scanned_by)}`;
        svg += `<circle cx="${x}" cy="${y}" r="5" fill="${color}" stroke="white" stroke-width="2"><title>${title}</title></circle>`;
      }
    }
    svg += `</svg>`;
    container.innerHTML = svg;
    const byAgency = {};
    for (const s of staff) byAgency[s.agency] = (byAgency[s.agency] || 0) + 1;
    const statsBox = $("#mapStats");
    if (statsBox) {
      const regionsWithOfficers = Object.keys(counts).filter((r) => counts[r] > 0).length;
      const regionsTotal = map.regions.length;
      const lowRegions = map.regions.filter((r) => (counts[r.name] || 0) === 0).length;
      const notFoundScans = scans.filter((s) => !s.found).length;
      statsBox.innerHTML = `
        <div class="map-stat"><strong>${staff.length}</strong><span>Officers located</span></div>
        <div class="map-stat"><strong>${regionsWithOfficers}/${regionsTotal}</strong><span>Regions covered</span></div>
        <div class="map-stat"><strong>${lowRegions}</strong><span>Regions with 0 officers</span></div>
        <div class="map-stat"><strong>${reports.length}</strong><span>Reports located</span></div>
        <div class="map-stat"><strong>${scans.length}</strong><span>Scans located</span></div>
        <div class="map-stat"><strong>${notFoundScans}</strong><span>Scans not found</span></div>`;
    }
    if (legend) {
      legend.innerHTML = `<span class="swatches"><span class="sw" style="background:#e8f1ec"></span><span class="sw" style="background:#bfe0cc"></span><span class="sw" style="background:#7fc09a"></span><span class="sw" style="background:#5da97d"></span><span class="sw" style="background:#d3a949"></span></span><span>Fewer → more officers</span><span>Showing ${staff.length} officers · ${reports.length} reports · ${scans.length} scans</span>`;
    }
    const regionsBox = $("#mapRegions");
    if (regionsBox) {
      const reportCounts = {};
      const scanCounts = {};
      const notFoundCounts = {};
      for (const r of reports) { const reg = regionOf(r.longitude, r.latitude); reportCounts[reg] = (reportCounts[reg] || 0) + 1; }
      for (const sc of scans) { const reg = regionOf(sc.longitude, sc.latitude); scanCounts[reg] = (scanCounts[reg] || 0) + 1; if (!sc.found) notFoundCounts[reg] = (notFoundCounts[reg] || 0) + 1; }
      const ranked = map.regions.map((r) => ({ name: r.name, off: counts[r.name] || 0, rep: reportCounts[r.name] || 0, scn: scanCounts[r.name] || 0, nf: notFoundCounts[r.name] || 0 })).sort((a, b) => b.off - a.off || a.name.localeCompare(b.name));
      regionsBox.innerHTML = ranked.map((r) => `
        <div class="map-region-row ${r.off === 0 ? "empty" : ""}">
          <span class="map-region-name">${escapeHtml(r.name)}</span>
          <span class="map-region-counts">
            <span title="Officers">${r.off}</span>
            <span title="Reports">${r.rep}</span>
            <span title="Scans">${r.scn}</span>
            <span title="Not found">${r.nf}</span>
          </span>
        </div>`).join("");
    }
    let tip = document.getElementById("mapTip");
    if (!tip) { tip = document.createElement("div"); tip.id = "mapTip"; tip.className = "map-tip"; document.body.appendChild(tip); }
    let focusedPath = null;
    const showRegionTip = (path, clientX, clientY) => {
      const t = path.querySelector("title");
      if (!t) return;
      const lines = t.textContent.split("\n");
      tip.innerHTML = `<strong>${escapeHtml(lines[0])}</strong>` + lines.slice(1).map((l) => `<div>${escapeHtml(l)}</div>`).join("");
      tip.style.left = Math.min(window.innerWidth - 270, clientX + 14) + "px";
      tip.style.top = Math.min(window.innerHeight - 120, clientY + 14) + "px";
      tip.classList.add("show");
    };
    const hideRegionTip = () => { if (!focusedPath) tip.classList.remove("show"); };
    const regionRect = (path) => path.getBoundingClientRect();
    container.querySelectorAll(".map-region").forEach((path) => {
      path.addEventListener("mousemove", (e) => { showRegionTip(path, e.clientX, e.clientY); });
      path.addEventListener("mouseleave", hideRegionTip);
      path.addEventListener("focus", () => {
        document.querySelectorAll(".map-region--focused").forEach((p) => p.classList.remove("map-region--focused"));
        path.classList.add("map-region--focused");
        focusedPath = path;
        const rect = regionRect(path);
        showRegionTip(path, rect.left + rect.width / 2, rect.top + rect.height / 2);
      });
      path.addEventListener("blur", () => {
        path.classList.remove("map-region--focused");
        focusedPath = null;
        hideRegionTip();
      });
      path.addEventListener("click", () => {
        path.focus();
      });
    });
  } catch (error) {
    if (container) container.innerHTML = `<p class="empty-queue" style="padding:12px;">${escapeHtml(error.message)}</p>`;
  }
}

function shareLocation() {
  if (!currentUser || currentUser.role === "public") return;
  if (!("geolocation" in navigator)) return;
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      apiRequest("/api/location", { method: "POST", body: { latitude: pos.coords.latitude, longitude: pos.coords.longitude } }).catch(() => {});
    },
    () => { /* permission denied; ignore */ },
    { enableHighAccuracy: false, timeout: 10000, maximumAge: 300000 }
  );
}

async function loadDashboard() {
  if (!currentUser) return;
  try {
    const dashboard = await apiRequest("/api/dashboard");
    const title = $("#roleDashboardTitle");
    const badge = $("#roleDashboardBadge");
    const modules = $("#roleDashboardModules");
    if (title) title.textContent = dashboard.role_label;
    if (badge) badge.textContent = dashboard.agency ? dashboard.agency.toUpperCase() : "PUBLIC";
    loadTasks();
    renderDashboardVisuals(dashboard);
    if (modules) {
      modules.innerHTML = (dashboard.modules || []).length
        ? dashboard.modules.map((name) => `<div class="result-field"><small>Module</small><strong>${escapeHtml(name)}</strong></div>`).join("")
        : `<p class="empty-queue">No modules available for this role.</p>`;
    }
  } catch {
    // Dashboard loads again when the registry view opens.
  }
}

async function initializeQueues() {
  const queues = [];
  if (canAccessView("police")) queues.push(renderReportQueue("police"));
  if (currentUser?.division === "fda") queues.push(renderReportQueue("fda"));
  if (canAccessView("head-office")) queues.push(loadHeadOffice());
  if (isDepartmentStaff()) queues.push(loadMessages());
  queues.push(loadDashboard(), loadMyRegistry());
  if (canApproveRecords()) queues.push(loadPendingRegistry());
  if (canViewAllUsers()) queues.push(loadOrganizationOverview());
  if (isHeadUser()) queues.push(loadAiConfig());
  const mapPanel = $("#mapPanel");
  if (mapPanel && !mapPanel.hidden) queues.push(loadMap());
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
  $("#registryKind").addEventListener("change", renderRegistryFields);
  renderRegistryFields();
  $("#registryForm").addEventListener("submit", submitRegistryForm);
  $("#registryPendingQueue").addEventListener("click", reviewRegistryRecord);
  $("#refreshRegistryPending").addEventListener("click", loadPendingRegistry);
  $("#refreshMyRecords").addEventListener("click", loadMyRegistry);
  $("#refreshOverview").addEventListener("click", loadOrganizationOverview);
  $("#refreshTasks")?.addEventListener("click", loadTasks);
  $("#refreshMap")?.addEventListener("click", loadMap);
  document.querySelectorAll("#mapLayers .layer-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      btn.classList.toggle("active");
      const layer = btn.dataset.layer;
      if (!window.mapLayerState) window.mapLayerState = { officers: true, reports: true, scans: true };
      window.mapLayerState[layer] = btn.classList.contains("active");
      loadMap();
    });
  });
  $("#openAiConfig")?.addEventListener("click", () => openDrawer("aiConfigPanel", "AI settings"));
  document.querySelectorAll("[data-close-drawer]").forEach((el) => el.addEventListener("click", closeDrawer));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  $("#aiInsightForm")?.addEventListener("submit", runAiInsight);
  $("#assistantForm")?.addEventListener("submit", runAssistant);
  $("#aiConfigForm")?.addEventListener("submit", saveAiConfig);
  $("#clearAiConfig")?.addEventListener("click", clearAiConfig);
  $("#accountButton").addEventListener("click", () => changeView("access"));
  $("#vehicleSearchForm").addEventListener("submit", (event) => {
    event.preventDefault();
    handleVehicleSearch($("#vehicleQuery").value);
  });
  $("#driverCheckForm").addEventListener("submit", handleDriverCheck);
  $("#startCheckPlateScan").addEventListener("click", () => startBarcodeScanner("vehicle", "checkPlate"));
  $("#startCheckLicenseScan").addEventListener("click", () => startBarcodeScanner("vehicle", "checkLicense"));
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
