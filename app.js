/**
 * ==============================================================================
 * 檔案名稱：app.js
 * 專案名稱：其他子女資料審查系統 - 學生端互動與上傳邏輯 (GitHub Pages)
 * 說明：
 *    1. 透過 Google Identity Services (GIS) 限制 @stust.edu.tw 網域帳號登入。
 *    2. 使用 Text/Plain POST 呼叫 Google Apps Script (GAS) 讀寫 Google Sheets 清冊
 *       （避免觸發瀏覽器複雜 CORS Preflight 失敗），全程以 .textContent 防 XSS。
 *    3. 上傳檔案時先向 GAS 申請 5 分鐘效期 HMAC-SHA256 票證，再直傳 QNAP NAS
 *       之 /api/upload.php（透過 Tailscale Funnel HTTPS）。
 * ==============================================================================
 */

// ==============================================================================
// 【部署前必填設定】請依 DEPLOYMENT_GUIDE.md 替換為實際環境網址與 Client ID
// ==============================================================================

/** @constant {string} GOOGLE_CLIENT_ID - Google Cloud OAuth 2.0 網頁應用程式用戶端 ID */
const GOOGLE_CLIENT_ID = "419316334750-vtci353iutgd271057cqbi45d48v5ej6.apps.googleusercontent.com";

/** @constant {string} ALLOWED_DOMAIN - 僅允許登入之學校 Google Workspace 網域 */
const ALLOWED_DOMAIN = "stust.edu.tw";

/** @constant {string} GAS_WEB_APP_URL - Google Apps Script Web App 發布網址 (/exec) */
const GAS_WEB_APP_URL = "https://script.google.com/macros/s/AKfycbwf-KJJquNYkvzC_dLbeoD1PXtcAVBnSGoawExp_il44zo4aiE5UdxWCgz2AJyH7Yyglg/exec";

/** @constant {string} NAS_UPLOAD_URL - NAS 透過 Tailscale Funnel 對外公開之上傳端點 */
const NAS_UPLOAD_URL = "https://l101-nas.tailbf5fb.ts.net/other_children/api/upload.php";

/** @constant {number} MAX_FILE_SIZE_BYTES - 前端初步防呆限制之單檔大小上限（10 MB） */
const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;

// ==============================================================================
// 前端執行狀態（僅保留於記憶體，不存入 localStorage 以降低 XSS/共用電腦風險）
// ==============================================================================
let currentIdToken = "";
let currentEmail = "";
let currentAccount = "";
let currentProfileSaved = false;
let currentReviewStatus = "未上傳";
let isLockedApproved = false;
let toastTimer = null;


/**
 * 函式名稱：initGoogleSignIn
 * 用途說明：
 *    初始化 Google Identity Services (GIS) 並於 #googleBtnContainer 繪製登入按鈕。
 *    若 GIS SDK 尚未載入完成則自動延遲重試。
 * 參數 (Parameters)：
 *    無
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function initGoogleSignIn() {
  if (!window.google || !window.google.accounts || !window.google.accounts.id) {
    setTimeout(initGoogleSignIn, 200);
    return;
  }

  window.google.accounts.id.initialize({
    client_id: GOOGLE_CLIENT_ID,
    callback: handleCredentialResponse,
    hosted_domain: ALLOWED_DOMAIN, // UI 層提示限定 stust.edu.tw（實際強制驗簽於 GAS 後端執行）
    auto_select: false
  });

  const btnContainer = document.getElementById("googleBtnContainer");
  btnContainer.textContent = "";
  window.google.accounts.id.renderButton(btnContainer, {
    theme: "outline",
    size: "large",
    text: "signin_with",
    shape: "rectangular",
    locale: "zh_TW",
    width: 280
  });
}


/**
 * 函式名稱：computeLocalSemester
 * 用途說明：
 *    依瀏覽器本地日期暫時試算當前學期代碼（8/1~1/14 第1學期；1/15~7/31 第2學期），
 *    供學生剛登入尚未等待 GAS 回應前先行顯示，避免畫面卡在「學期載入中...」。
 *    最終寫入與票證學期仍一律以 GAS 後端計算結果為準。
 * 參數 (Parameters)：
 *    無
 * 回傳值 (Returns)：
 *    @returns {string} 學期代碼字串（例："115-1"）。
 */
function computeLocalSemester() {
  const now = new Date();
  const rocYear = now.getFullYear() - 1911;
  const month = now.getMonth() + 1;
  const day = now.getDate();
  if (month >= 8) return `${rocYear}-1`;
  if (month === 1 && day <= 14) return `${rocYear - 1}-1`;
  return `${rocYear - 1}-2`;
}


/**
 * 函式名稱：handleCredentialResponse
 * 用途說明：
 *    接收 Google 登入回傳之 ID Token (JWT)，解析 Payload 進行前端初步網域檢查，
 *    立即預填學號與試算學期（不需等待儲存），並交由 GAS 後端執行正式驗簽與讀取學生資料。
 * 參數 (Parameters)：
 *    @param {Object} response - GIS 回調物件，內含 credential (JWT ID Token 字串)。
 * 回傳值 (Returns)：
 *    @returns {Promise<void>}
 */
async function handleCredentialResponse(response) {
  const loginErrorBox = document.getElementById("loginErrorBox");
  loginErrorBox.style.display = "none";

  try {
    const idToken = response && response.credential ? response.credential : "";
    if (!idToken) {
      throw new Error("未取得 Google 登入憑證，請重新登入。");
    }

    // 僅作前端體驗提示解析；正式安全驗簽一律由 GAS 後端呼叫 Google tokeninfo 執行
    const payloadPart = idToken.split(".")[1] || "";
    const normalized = payloadPart.replace(/-/g, "+").replace(/_/g, "/");
    const claims = JSON.parse(decodeURIComponent(escape(atob(normalized))));
    const email = String(claims.email || "").toLowerCase();
    const hd = String(claims.hd || "").toLowerCase();

    if (hd !== ALLOWED_DOMAIN || !email.endsWith("@" + ALLOWED_DOMAIN)) {
      throw new Error("僅開放南臺科技大學 @stust.edu.tw 網域 Google 帳號登入。");
    }

    currentIdToken = idToken;
    currentEmail = email;
    currentAccount = email.split("@")[0].toUpperCase();

    document.getElementById("loginSection").style.display = "none";
    document.getElementById("appSection").style.display = "block";
    document.getElementById("userEmailLabel").textContent = currentEmail;

    // 登入當下立即顯示學期與由帳號萃取之學號（無須等 GAS 回應或按下儲存後才出現）
    document.getElementById("semesterBadge").textContent = computeLocalSemester() + " 學期";
    document.getElementById("studentId").value = currentAccount;

    await loadStudentProfile();
  } catch (err) {
    currentIdToken = "";
    loginErrorBox.textContent = err.message || "登入驗證失敗，請重試。";
    loginErrorBox.style.display = "block";
  }
}


/**
 * 函式名稱：signOut
 * 用途說明：
 *    登出當前帳號、清空記憶體憑證與畫面資料，並切換回 Google 登入畫面。
 * 參數 (Parameters)：
 *    無
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function signOut() {
  if (window.google && window.google.accounts && window.google.accounts.id) {
    window.google.accounts.id.disableAutoSelect();
  }
  currentIdToken = "";
  currentEmail = "";
  currentAccount = "";
  currentProfileSaved = false;
  isLockedApproved = false;

  document.getElementById("profileForm").reset();
  document.getElementById("appSection").style.display = "none";
  document.getElementById("loginSection").style.display = "block";
  showToast("已安全登出帳號。", "info");
}


/**
 * 函式名稱：callGasApi
 * 用途說明：
 *    統一封裝對 GAS Web App 的非同步 HTTP POST 請求。
 *    使用 Content-Type: text/plain;charset=utf-8 送出 JSON，避免瀏覽器發送 CORS OPTIONS 預檢請求。
 * 參數 (Parameters)：
 *    @param {string} action - 後端動作名稱（如 "get_profile"、"save_profile"、"issue_upload_ticket"）。
 *    @param {Object} [payload={}] - 欲附加之業務參數物件。
 * 回傳值 (Returns)：
 *    @returns {Promise<Object>} GAS 回傳之解析後 JSON 物件。
 */
async function callGasApi(action, payload) {
  const bodyObj = Object.assign({ action: action, id_token: currentIdToken }, payload || {});
  const res = await fetch(GAS_WEB_APP_URL, {
    method: "POST",
    mode: "cors",
    headers: { "Content-Type": "text/plain;charset=utf-8" },
    body: JSON.stringify(bodyObj)
  });

  if (!res.ok) {
    throw new Error("GAS 伺服器連線失敗 (HTTP " + res.status + ")");
  }

  const json = await res.json();
  if (json.status !== "ok") {
    throw new Error(json.message || "伺服器回傳錯誤。");
  }
  return json;
}


/**
 * 函式名稱：loadStudentProfile
 * 用途說明：
 *    向 GAS 取得本學期審查狀態、已上傳檔名與基本資料（若新學期尚未建檔則自動帶入歷史資料）。
 * 參數 (Parameters)：
 *    無
 * 回傳值 (Returns)：
 *    @returns {Promise<void>}
 */
async function loadStudentProfile() {
  if (!currentIdToken) return;
  const refreshBtn = document.getElementById("refreshStatusBtn");
  refreshBtn.disabled = true;

  try {
    const data = await callGasApi("get_profile");
    document.getElementById("semesterBadge").textContent = data.semester + " 學期";
    currentProfileSaved = Boolean(data.is_current_term_exists);
    currentReviewStatus = data.review_status || "未上傳";
    isLockedApproved = Boolean(data.is_locked);

    populateForm(data.profile || {}, data.email || currentEmail, data.account || currentAccount);
    renderStatusBanner(data);
    toggleAdultRequirement();
    setFormLocked(isLockedApproved);
  } catch (err) {
    showToast("讀取資料失敗：" + err.message, "error");
    // 若 Token 過期則自動導回登入畫面
    if (String(err.message).indexOf("登入") !== -1 || String(err.message).indexOf("Token") !== -1) {
      signOut();
    }
  } finally {
    refreshBtn.disabled = false;
  }
}


/**
 * 函式名稱：populateForm
 * 用途說明：
 *    將後端回傳之學生 8 欄位基本資料填入表單，並觸發年齡試算提示。
 * 參數 (Parameters)：
 *    @param {Object} profile - 包含 8 個欄位之學生資料物件。
 *    @param {string} email - 經驗證之學校信箱。
 *    @param {string} account - 萃取並大寫化之學號帳號。
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function populateForm(profile, email, account) {
  document.getElementById("educationSystem").value = profile.education_system || "";
  document.getElementById("department").value = profile.department || "";
  document.getElementById("className").value = profile.class_name || "";
  document.getElementById("studentId").value = profile.student_id || account || currentAccount || "";
  document.getElementById("studentName").value = profile.student_name || "";
  document.getElementById("childName").value = profile.child_name || "";
  document.getElementById("childBirthday").value = profile.child_birthday || "";
  document.getElementById("adultStatus").value = profile.adult_status || "";
  if (email) {
    document.getElementById("userEmailLabel").textContent = email;
  }
  updateAgeHint();
}


/**
 * 函式名稱：updateAgeHint
 * 用途說明：
 *    依據學生填入之其他子女生日即時計算目前實歲，提供「成年 / 未成年」選擇參考提示。
 * 參數 (Parameters)：
 *    無
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function updateAgeHint() {
  const bdayVal = document.getElementById("childBirthday").value;
  const hint = document.getElementById("ageHint");
  if (!bdayVal) {
    hint.textContent = "選擇生日後將自動試算是否滿 18 歲供參考";
    return;
  }

  const birth = new Date(bdayVal + "T00:00:00");
  if (isNaN(birth.getTime())) return;
  const today = new Date();
  let age = today.getFullYear() - birth.getFullYear();
  const mDiff = today.getMonth() - birth.getMonth();
  if (mDiff < 0 || (mDiff === 0 && today.getDate() < birth.getDate())) {
    age--;
  }
  hint.textContent = age >= 18
    ? `試算目前約 ${age} 歲（已滿 18 歲，請選「成年」並檢附在學證明）`
    : `試算目前約 ${age} 歲（未滿 18 歲，可選「未成年」免附在學證明）`;
}


/**
 * 函式名稱：toggleAdultRequirement
 * 用途說明：
 *    依據「是否成年」下拉選單狀態，動態隱藏或顯示「在學證明」上傳區塊。
 * 參數 (Parameters)：
 *    無
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function toggleAdultRequirement() {
  const adultVal = document.getElementById("adultStatus").value;
  const enrollCard = document.getElementById("enrollmentUploadCard");
  const minorNotice = document.getElementById("minorExemptNotice");

  if (adultVal === "未成年") {
    enrollCard.style.display = "none";
    minorNotice.style.display = "block";
  } else {
    enrollCard.style.display = "flex";
    minorNotice.style.display = "none";
  }
}


/**
 * 函式名稱：renderStatusBanner
 * 用途說明：
 *    將本學期審查狀態、審查意見、前次退件意見備註、已上傳檔名與時間戳安全渲染至畫面。
 * 參數 (Parameters)：
 *    @param {Object} data - GAS get_profile 回傳之完整資料物件。
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function renderStatusBanner(data) {
  const status = String(data.review_status || "未上傳").trim();
  const files = data.files || {};
  const adultStatus = (data.profile && data.profile.adult_status) ? data.profile.adult_status : "";
  const badge = document.getElementById("reviewStatusBadge");

  // 若狀態仍為「未上傳」但已上傳其中一份文件，明確提示尚缺哪一份文件（例如：在學證明未上傳）
  let displayStatus = status;
  let partialMissingHint = "";
  if (status === "未上傳") {
    if (files.household && !files.enrollment && adultStatus !== "未成年") {
      displayStatus = "尚缺在學證明";
      partialMissingHint = "戶口名簿已上傳成功，但「在學證明」尚未上傳，請補齊後系統將自動轉為「待審」。";
    } else if (!files.household && files.enrollment) {
      displayStatus = "尚缺戶口名簿";
      partialMissingHint = "在學證明已上傳成功，但「戶口名簿」尚未上傳，請補齊後系統將自動轉為「待審」。";
    }
  }
  badge.textContent = displayStatus;

  const classMap = {
    "未上傳": "unuploaded",
    "尚缺在學證明": "pending",
    "尚缺戶口名簿": "pending",
    "待審": "pending",
    "通過": "pass",
    "退件": "fail",
    "其他": "other"
  };
  badge.className = "status-badge " + (classMap[displayStatus] || "unuploaded");

  const defaultOpinionMap = {
    "未上傳": "尚未完成文件上傳，請先儲存基本資料後上傳證明文件。",
    "待審": "已收到您的檔案，承辦人員審查中，請靜候結果。",
    "通過": "恭喜！您的其他子女資料已審查通過。",
    "退件": "資料有誤或證件缺漏，請依退件意見重新上傳。",
    "其他": "請留意下方審查意見說明，如有疑問請洽 L101 辦公室。"
  };
  document.getElementById("reviewOpinionBox").textContent =
    data.review_opinion || partialMissingHint || defaultOpinionMap[status] || "尚無審查意見。";

  const remarkWrap = document.getElementById("remarkHistoryWrap");
  if (data.remark_history) {
    document.getElementById("remarkHistoryBox").textContent = data.remark_history;
    remarkWrap.style.display = "block";
  } else {
    remarkWrap.style.display = "none";
  }

  document.getElementById("householdFileLabel").textContent =
    files.household ? "目前檔案：" + files.household : "目前檔案：尚未上傳";
  document.getElementById("enrollmentFileLabel").textContent =
    files.enrollment ? "目前檔案：" + files.enrollment : "目前檔案：尚未上傳";

  document.getElementById("lastUploadTimeLabel").textContent =
    "最後上傳時間：" + (data.last_upload_time || "尚無紀錄");
  document.getElementById("lastReviewTimeLabel").textContent =
    "最後審查時間：" + (data.last_review_time || "尚無紀錄");
}


/**
 * 函式名稱：setFormLocked
 * 用途說明：
 *    當本學期審查狀態為「通過」時，鎖定所有輸入欄位、儲存鈕與上傳按鈕，防止事後抽換證件。
 * 參數 (Parameters)：
 *    @param {boolean} locked - true 代表已通過須鎖定；false 代表開放編輯與上傳。
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function setFormLocked(locked) {
  document.getElementById("lockedNotice").style.display = locked ? "block" : "none";
  const controls = document.querySelectorAll(
    "#profileForm input:not(#studentId), #profileForm select, #saveProfileBtn, #householdFileInput, #uploadHouseholdBtn, #enrollmentFileInput, #uploadEnrollmentBtn"
  );
  controls.forEach((el) => {
    el.disabled = locked;
  });
}


/**
 * 函式名稱：handleSaveProfile
 * 用途說明：
 *    攔截表單送出事件，驗證 8 個必填欄位後呼叫 GAS save_profile 寫入 Google Sheets。
 * 參數 (Parameters)：
 *    @param {Event} event - Form onsubmit 事件物件。
 * 回傳值 (Returns)：
 *    @returns {Promise<void>}
 */
async function handleSaveProfile(event) {
  event.preventDefault();
  if (isLockedApproved) {
    showToast("本學期已審查通過並鎖定，無法修改資料。", "error");
    return;
  }

  const profile = {
    education_system: document.getElementById("educationSystem").value.trim(),
    department: document.getElementById("department").value.trim(),
    class_name: document.getElementById("className").value.trim(),
    student_id: document.getElementById("studentId").value.trim().toUpperCase(),
    student_name: document.getElementById("studentName").value.trim(),
    child_name: document.getElementById("childName").value.trim(),
    child_birthday: document.getElementById("childBirthday").value.trim(),
    adult_status: document.getElementById("adultStatus").value.trim()
  };

  const saveBtn = document.getElementById("saveProfileBtn");
  saveBtn.disabled = true;
  saveBtn.textContent = "儲存中...";

  try {
    const res = await callGasApi("save_profile", { profile: profile });
    currentProfileSaved = true;
    showToast(res.message || "基本資料已儲存成功！", "success");
    await loadStudentProfile();
  } catch (err) {
    showToast("儲存失敗：" + err.message, "error");
  } finally {
    saveBtn.disabled = isLockedApproved;
    saveBtn.textContent = "儲存基本資料";
  }
}


/**
 * 函式名稱：handleFileUpload
 * 用途說明：
 *    執行兩段式安全上傳流程：
 *    1. 先向 GAS 申請短期（5 分鐘）HMAC-SHA256 上傳票證（若狀態為通過，GAS 會直接拒發）。
 *    2. 再攜帶 ticket_b64、signature 與實體檔案以 multipart/form-data 直傳 NAS /api/upload.php。
 *    3. NAS 驗證、跨副檔名清除舊檔並寫入後自動回調 GAS 更新 Google Sheets（退件自動重設待審）。
 * 參數 (Parameters)：
 *    @param {"戶口名簿"|"在學證明"} docType - 白名單文件類型名稱。
 * 回傳值 (Returns)：
 *    @returns {Promise<void>}
 */
async function handleFileUpload(docType) {
  if (isLockedApproved) {
    showToast("本學期已審查通過並鎖定，禁止重新上傳檔案。", "error");
    return;
  }
  if (!currentProfileSaved) {
    showToast("請先點擊「儲存基本資料」完成本學期資料建檔，再上傳檔案。", "error");
    return;
  }

  const inputId = docType === "戶口名簿" ? "householdFileInput" : "enrollmentFileInput";
  const btnId = docType === "戶口名簿" ? "uploadHouseholdBtn" : "uploadEnrollmentBtn";
  const fileInput = document.getElementById(inputId);
  const uploadBtn = document.getElementById(btnId);

  if (!fileInput.files || fileInput.files.length === 0) {
    showToast("請先選擇欲上傳之" + docType + "檔案（JPG / PNG / WebP / PDF）。", "error");
    return;
  }

  const file = fileInput.files[0];
  if (file.size > MAX_FILE_SIZE_BYTES) {
    showToast("檔案超過 10 MB 上限，請壓縮後再上傳。", "error");
    return;
  }

  const origBtnText = uploadBtn.textContent;
  uploadBtn.disabled = true;
  uploadBtn.textContent = "驗證並上傳中...";

  try {
    // 步驟 1：向 GAS 申請短期 HMAC 簽章上傳票證
    const ticketRes = await callGasApi("issue_upload_ticket", { doc_type: docType });

    // 步驟 2：組裝 multipart/form-data 經 Tailscale Funnel 送至 NAS PHP
    const formData = new FormData();
    formData.append("ticket_b64", ticketRes.ticket_b64);
    formData.append("signature", ticketRes.signature);
    formData.append("file", file);

    const upRes = await fetch(NAS_UPLOAD_URL, {
      method: "POST",
      mode: "cors",
      body: formData
    });

    const upJson = await upRes.json();
    if (!upRes.ok || upJson.status !== "ok") {
      throw new Error(upJson.message || "檔案上傳至 NAS 失敗。");
    }

    fileInput.value = "";
    showToast(upJson.message || (docType + "已上傳成功！"), "success");
    // 上傳成功後立即重新向 GAS 拉取最新狀態（退件重傳後將顯示「待審」）
    await loadStudentProfile();
  } catch (err) {
    showToast("上傳失敗：" + err.message, "error");
  } finally {
    uploadBtn.disabled = isLockedApproved;
    uploadBtn.textContent = origBtnText;
  }
}


/**
 * 函式名稱：showToast
 * 用途說明：
 *    於畫面右下角顯示暫時性浮動狀態通知，3.5 秒後自動淡出。
 * 參數 (Parameters)：
 *    @param {string} msg - 通知文字內容（以 .textContent 寫入防 XSS）。
 *    @param {"success"|"error"|"info"} [type="info"] - 通知色彩樣式類型。
 * 回傳值 (Returns)：
 *    @returns {void}
 */
function showToast(msg, type) {
  const toast = document.getElementById("toast");
  toast.textContent = msg;
  toast.className = "toast show " + (type || "info");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.classList.remove("show");
  }, 3800);
}


// DOM 載入完成後啟動 Google 網域登入元件初始化
window.addEventListener("DOMContentLoaded", initGoogleSignIn);
