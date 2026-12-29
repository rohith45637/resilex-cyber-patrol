/**
 * Phase 10 English / Tamil UI translations for menus, buttons, status labels, and risk levels.
 * Note: Red-flag descriptions deliberately remain in English per Phase 10 specification.
 */

export const SUPPORTED_LANGUAGES = [
  { code: 'en', label: 'EN' },
  { code: 'ta', label: 'தமிழ்' },
]

const TRANSLATIONS = {
  en: {
    appSubtitle: 'Cyber Patrolling Console · Local Cyber Intelligence',
    signOut: 'Sign Out',
    signedInAs: 'Signed in as',
    refreshSummary: 'Refresh Summary',
    loadSampleData: 'Load sample data',
    loadingSampleData: 'Loading sample data...',
    backToDashboard: 'Back to Dashboard',
    saveSettings: 'Save Settings',
    saving: 'Saving...',
    adminOnly: 'ADMIN ONLY',

    // Navigation menus
    'nav.dashboard': 'Dashboard',
    'nav.upload': 'Upload',
    'nav.indicators': 'Indicators',
    'nav.intel': 'Intel',
    'nav.websites': 'Websites',
    'nav.network': 'Network Graph',
    'nav.notices': 'Notices',
    'nav.monitoring': 'Monitoring',
    'nav.audit': 'Audit Log',
    'nav.settings': 'Settings',
    'nav.health': 'Health Check',

    // Guided steps
    'step.upload.label': 'Upload',
    'step.upload.desc': 'Daily complaint file',
    'step.review.label': 'Review',
    'step.review.desc': 'Inspect findings & risks',
    'step.verify.label': 'Verify',
    'step.verify.desc': 'Officer decision',
    'step.notice.label': 'Notice',
    'step.notice.desc': 'Section 79(3)(b) draft',

    // Dashboard
    dashboardTitle: 'Dashboard',
    dashboardSubtitle:
      'Live overview of complaints, websites, risk levels, website types, review status, and AI-officer agreement from stored database records.',
    complaintsCard: 'Total Complaints',
    websitesCard: 'Extracted Domains',
    criticalHighCard: 'Critical/High Risks',
    pendingReviewsCard: 'Pending Reviews',
    riskDistributionTitle: 'Risk Level Breakdown',
    websiteTypesTitle: 'Website Types',
    reviewStatusTitle: 'Review Status Breakdown',
    aiAgreementTitle: 'AI vs Officer Agreement',
    aiAgreementSubtitle: 'Officer decisions agreeing with initial AI website classification',
    noDataRecorded: 'No records stored yet.',
    reviewIndicators: 'Review Indicators',
    uploadAnotherFile: 'Upload Another File',
    uploadComplaintFile: 'Upload Complaint File',
    viewIndicators: 'View Indicators',
    openAuditLog: 'Open Audit Log',
    openWebsites: 'Open Websites',
    openNotices: 'Open Notices',

    // Actions / Buttons
    rescore: 'Re-score',
    rescoring: 'Re-scoring...',
    generateNotice: 'Generate notice',
    verifyEvidence: 'Verify evidence',
    scanUrl: 'Scan',
    rescanUrl: 'Re-scan',
    exportCsv: 'Export CSV',
    exportXlsx: 'Export XLSX',
    saveReview: 'Save Officer Review',
    refreshChecks: 'Refresh Checks',

    // Health page
    healthTitle: 'System Health Check',
    healthSubtitle:
      'Live readiness of local backend, SQLite database, Ollama LLM, Docker sandbox, Tesseract OCR, and GeoLite2 ASN.',
    healthLastChecked: 'Last checked',

    // Settings page
    settingsTitle: 'System Settings',
    networkSubtitle:
      'Interactive infrastructure graph linking complaints, domains, IPs, nameservers, SSL certificates, UPI IDs, phones, and social handles from stored local records.',
    monitoringSubtitle:
      'Passive domain watchlist comparing snapshots over time to raise change-detection alerts and export formula-safe reports.',
    settingsSubtitle:
      'Configure scoring weights, risk thresholds, categories, blacklist sources, and user accounts. Every change validates, creates a YAML backup, and records an audit entry.',
    'settings.tab.rules': 'Weights & Thresholds',
    'settings.tab.categories': 'Categories',
    'settings.tab.sources': 'Blacklist Sources',
    'settings.tab.users': 'Users',
  },
  ta: {
    appSubtitle: 'இணைய ரோந்து கட்டுப்பாட்டு மையம் · உள்ளூர் நுண்ணறிவு',
    signOut: 'வெளியேறு',
    signedInAs: 'உள்நுழைந்தவர்',
    refreshSummary: 'சுருக்கத்தை புதுப்பி',
    loadSampleData: 'மாதிரி தரவை ஏற்று',
    loadingSampleData: 'மாதிரி தரவு ஏற்றப்படுகிறது...',
    backToDashboard: 'முகப்புப்பலகைக்குத் திரும்பு',
    saveSettings: 'அமைப்புகளைச் சேமி',
    saving: 'சேமிக்கப்படுகிறது...',
    adminOnly: 'நிர்வாகி மட்டும்',

    // Navigation menus
    'nav.dashboard': 'முகப்புப்பலகை',
    'nav.upload': 'பதிவேற்றம்',
    'nav.indicators': 'குறிகாட்டிகள்',
    'nav.intel': 'நுண்ணறிவு',
    'nav.websites': 'இணையதளங்கள்',
    'nav.network': 'வலைப்பின்னல் வரைபடம்',
    'nav.notices': 'அறிவிப்புகள்',
    'nav.monitoring': 'கண்காணிப்பு',
    'nav.audit': 'தணிக்கை பதிவு',
    'nav.settings': 'அமைப்புகள்',
    'nav.health': 'ஆரோக்கிய சோதனை',

    // Guided steps
    'step.upload.label': 'பதிவேற்றம்',
    'step.upload.desc': 'தினசரி புகார் கோப்பு',
    'step.review.label': 'ஆய்வு',
    'step.review.desc': 'ஆபத்து & குறிகாட்டிகள்',
    'step.verify.label': 'சரிபார்ப்பு',
    'step.verify.desc': 'அதிகாரி முடிவு',
    'step.notice.label': 'அறிவிப்பு',
    'step.notice.desc': 'பிரிவு 79(3)(b) வரைவு',

    // Dashboard
    dashboardTitle: 'முகப்புப்பலகை',
    dashboardSubtitle:
      'சேமிக்கப்பட்ட தரவிலிருந்து புகார்கள், இணையதளங்கள், அபாய நிலைகள், ஆய்வு நிலை மற்றும் AI-அதிகாரி ஒப்புதல் சுருக்கம்.',
    complaintsCard: 'மொத்த புகார்கள்',
    websitesCard: 'கண்டறியப்பட்ட டொமைன்கள்',
    criticalHighCard: 'அபாய / உயர் நிலை தளங்கள்',
    pendingReviewsCard: 'நிலுவையில் உள்ள ஆய்வுகள்',
    riskDistributionTitle: 'அபாய நிலை விவரம்',
    websiteTypesTitle: 'இணையதள வகைகள்',
    reviewStatusTitle: 'ஆய்வு நிலை விவரம்',
    aiAgreementTitle: 'AI - அதிகாரி ஒப்புதல்',
    aiAgreementSubtitle: 'AI வகைப்படுத்தலுடன் ஒத்துப்போகும் அதிகாரி முடிவுகள்',
    noDataRecorded: 'தரவு எதுவும் இன்னும் சேமிக்கப்படவில்லை.',
    reviewIndicators: 'குறிகாட்டிகளை ஆய்வு செய்',
    uploadAnotherFile: 'மற்றொரு கோப்பைப் பதிவேற்று',
    uploadComplaintFile: 'புகார் கோப்பைப் பதிவேற்று',
    viewIndicators: 'குறிகாட்டிகளைப் பார்',
    openAuditLog: 'தணிக்கை பதிவைத் திற',
    openWebsites: 'இணையதளங்களைத் திற',
    openNotices: 'அறிவிப்புகளைத் திற',

    // Actions / Buttons
    rescore: 'மறுமதிப்பீடு செய்',
    rescoring: 'மறுமதிப்பீடு செய்யப்படுகிறது...',
    generateNotice: 'அறிவிப்பை உருவாக்கு',
    verifyEvidence: 'ஆதாரத்தை சரிபார்',
    scanUrl: 'ஸ்கேன் செய்',
    rescanUrl: 'மீண்டும் ஸ்கேன்',
    exportCsv: 'CSV ஏற்றுமதி',
    exportXlsx: 'XLSX ஏற்றுமதி',
    saveReview: 'அதிகாரி முடிவைச் சேமி',
    refreshChecks: 'சோதனைகளைப் புதுப்பி',

    // Health page
    healthTitle: 'கணினி ஆரோக்கிய சோதனை',
    healthSubtitle:
      'பின்புல சேவை, தரவுத்தளம், Ollama LLM, Docker, OCR மற்றும் GeoLite2 நிலைகள்.',
    healthLastChecked: 'கடைசி சோதனை',

    // Settings page
    settingsTitle: 'கணினி அமைப்புகள்',
    networkSubtitle:
      'சேமிக்கப்பட்ட தரவிலிருந்து புகார்கள், டொமைன்கள், IP முகவரி, UPI ID, தொலைபேசி மற்றும் சமூக ஊடக இணைப்புகளைக் காட்டும் வரைபடம்.',
    monitoringSubtitle:
      'டொமைன் மாற்றங்களைக் கண்காணித்து எச்சரிக்கைகளை உருவாக்கி CSV/XLSX அறிக்கைகளாக ஏற்றுமதி செய்யும் கண்காணிப்புப் பகுதி.',
    settingsSubtitle:
      'மதிப்பீட்டு எடைகள், அபாய வரம்புகள், வகைகள், கருப்புப் பட்டியல் ஆதாரங்கள் மற்றும் பயனர்களை நிர்வகிக்கவும்.',
    'settings.tab.rules': 'எடைகள் & வரம்புகள்',
    'settings.tab.categories': 'வகைகள்',
    'settings.tab.sources': 'ஆதாரங்கள்',
    'settings.tab.users': 'பயனர்கள்',
  },
}

const RISK_LEVEL_LABELS = {
  ta: {
    Critical: 'அபாயகரமானது (Critical)',
    High: 'அதிகம் (High)',
    Medium: 'நடுத்தர (Medium)',
    Low: 'குறைவு (Low)',
  },
}

const STATUS_LABELS = {
  ta: {
    // Correlation statuses
    New: 'புதியது',
    'Previously Reported': 'முன்பு புகாரளிக்கப்பட்டது',
    Blacklisted: 'கருப்புப் பட்டியல்',
    'Under Monitoring': 'கண்காணிப்பில்',
    'Previously Actioned': 'முன்பு நடவடிக்கை எடுக்கப்பட்டது',
    'Whitelisted/Benign': 'நம்பகமானது / பாதிப்பில்லாதது',

    // Review statuses
    Pending: 'நிலுவையில்',
    Confirmed: 'உறுதி செய்யப்பட்டது',
    Rejected: 'நிராகரிக்கப்பட்டது',
    'Needs further examination': 'மேலும் ஆய்வு தேவை',
    'Needs Further Examination': 'மேலும் ஆய்வு தேவை',
    Benign: 'பாதிப்பில்லாதது',
    'Benign / False Positive': 'பாதிப்பில்லாதது',

    // Health statuses
    ok: 'சரி',
    degraded: 'பகுதி கிடைக்கும்',
    warning: 'எச்சரிக்கை',
    unavailable: 'கிடைக்கவில்லை',
    error: 'பிழை',
    offline: 'இணைப்பற்றது',
    checking: 'சரிபார்க்கிறது',
  },
}

export function t(lang, key, fallback) {
  const dict = TRANSLATIONS[lang] || TRANSLATIONS.en
  if (Object.prototype.hasOwnProperty.call(dict, key)) {
    return dict[key]
  }
  if (Object.prototype.hasOwnProperty.call(TRANSLATIONS.en, key)) {
    return TRANSLATIONS.en[key]
  }
  return fallback !== undefined ? fallback : key
}

export function translateRiskLevel(lang, level) {
  if (!level) return '—'
  if (lang === 'ta') {
    return RISK_LEVEL_LABELS.ta[level] || level
  }
  return level
}

export function translateStatus(lang, statusLabel) {
  if (!statusLabel) return '—'
  if (lang === 'ta') {
    return STATUS_LABELS.ta[statusLabel] || statusLabel
  }
  return statusLabel
}
