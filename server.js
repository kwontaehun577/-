const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs/promises');
const path = require('path');
require('dotenv').config();

const app = express();
app.set('trust proxy', 1);

// 1. 보안 HTTP 헤더 설정
app.use(helmet());

// 2. CORS 설정 (쉼표로 구분된 다중 도메인 지원)
const rawOrigins = (process.env.ALLOWED_ORIGIN || '*').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, callback) => {
    if (!origin || rawOrigins.includes('*') || rawOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error('허용되지 않은 출처(Origin)입니다.'));
  },
  methods: ['POST', 'GET', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

// 3. 요청 본문 크기 제한
app.use(express.json({ limit: '20kb' }));

// 4. 이중 Rate Limiter (단기 폭주 차단 + 15분 누적 차단)
const burstLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: '단시간에 요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' }
});

const quoteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 6,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: '요청이 너무 많습니다. 15분 후에 다시 시도해 주세요.' }
});

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: '로그인 시도가 너무 많습니다. 15분 후 다시 시도해 주세요.' }
});

const WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL;
const ROLE_ID = '1513906239661150419';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin1234!';
const CONFIG_PATH = path.join(__dirname, 'site_config.json');

const DEFAULT_CONFIG = {
  acceptingOrders: true,
  remainingSlots: 2,
  minDueDate: '',
  notice: {
    enabled: true,
    text: '🎉 현재 신규 외주 슬롯 2건 오픈 중! 디스코드 서버(discord.gg/Jjf6vjvaQs)에서 빠른 상담이 가능합니다.'
  },
  queue: [
    { client: '유저#0001', botName: '커뮤니티 관리 & 티켓 봇', progress: 85, status: '테스트 중' },
    { client: '길드마스터', botName: '포인트 상점 & 출석 봇', progress: 40, status: '개발 중' }
  ]
};

let currentConfig = structuredClone(DEFAULT_CONFIG);

async function loadConfig() {
  try {
    const raw = await fs.readFile(CONFIG_PATH, 'utf-8');
    const parsed = JSON.parse(raw);
    currentConfig = {
      acceptingOrders: typeof parsed.acceptingOrders === 'boolean' ? parsed.acceptingOrders : DEFAULT_CONFIG.acceptingOrders,
      remainingSlots: Number.isInteger(parsed.remainingSlots) && parsed.remainingSlots >= 0 ? parsed.remainingSlots : DEFAULT_CONFIG.remainingSlots,
      minDueDate: typeof parsed.minDueDate === 'string' ? parsed.minDueDate.slice(0, 10) : '',
      notice: {
        enabled: Boolean(parsed.notice?.enabled),
        text: sanitizeText(parsed.notice?.text || '', 200)
      },
      queue: Array.isArray(parsed.queue) ? parsed.queue.slice(0, 20).map(item => ({
        client: sanitizeText(item.client || '의뢰인', 30),
        botName: sanitizeText(item.botName || '맞춤 봇', 60),
        progress: Math.max(0, Math.min(100, Number(item.progress) || 0)),
        status: sanitizeText(item.status || '대기 중', 20)
      })) : DEFAULT_CONFIG.queue
    };
  } catch {
    currentConfig = structuredClone(DEFAULT_CONFIG);
  }
}

async function saveConfig() {
  try {
    await fs.writeFile(CONFIG_PATH, JSON.stringify(currentConfig, null, 2), 'utf-8');
  } catch (err) {
    console.error('설정 파일 저장 경고:', err.message);
  }
}

function sanitizeText(str, maxLen = 1000) {
  if (typeof str !== 'string') return '';
  return str
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/@(everyone|here)/gi, '@\u200b$1')
    .trim()
    .slice(0, maxLen);
}

// 간단한 HMAC 서명 토큰 발급 및 검증 (24시간 유효)
const TOKEN_SECRET = crypto.createHash('sha256').update(ADMIN_PASSWORD + ':bot-dev-server-salt').digest();

function createAdminToken() {
  const exp = Date.now() + 24 * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ role: 'admin', exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyAdminToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8'));
    return data.role === 'admin' && typeof data.exp === 'number' && Date.now() < data.exp;
  } catch {
    return false;
  }
}

function requireAdmin(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!verifyAdminToken(token)) {
    return res.status(401).json({ error: '관리자 인증이 만료되었거나 올바르지 않습니다.' });
  }
  next();
}

// 헬스 체크
app.get('/', (req, res) => {
  res.status(200).json({ status: 'ok', service: '봇 개발 서버 API' });
});

// 공개 사이트 설정 조회
app.get('/api/config', (req, res) => {
  res.status(200).json(currentConfig);
});

// 관리자 로그인
app.post('/api/admin/login', adminLoginLimiter, (req, res) => {
  const { password } = req.body || {};
  if (typeof password !== 'string' || !password) {
    return res.status(400).json({ error: '비밀번호를 입력해 주세요.' });
  }
  const inputBuf = Buffer.from(password);
  const actualBuf = Buffer.from(ADMIN_PASSWORD);
  const isMatch = inputBuf.length === actualBuf.length && crypto.timingSafeEqual(inputBuf, actualBuf);
  if (!isMatch) {
    return res.status(401).json({ error: '관리자 비밀번호가 일치하지 않습니다.' });
  }
  return res.status(200).json({ token: createAdminToken() });
});

// 관리자 사이트 설정 업데이트
app.post('/api/admin/config', requireAdmin, async (req, res) => {
  const body = req.body || {};
  const acceptingOrders = typeof body.acceptingOrders === 'boolean' ? body.acceptingOrders : currentConfig.acceptingOrders;
  const remainingSlots = Number.isInteger(Number(body.remainingSlots))
    ? Math.max(0, Math.min(99, Number(body.remainingSlots)))
    : currentConfig.remainingSlots;
  const minDueDate = typeof body.minDueDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(body.minDueDate)
    ? body.minDueDate
    : '';
  const noticeEnabled = Boolean(body.notice?.enabled);
  const noticeText = sanitizeText(body.notice?.text || '', 200);
  const queue = Array.isArray(body.queue)
    ? body.queue.slice(0, 20).map(item => ({
        client: sanitizeText(item.client || '의뢰인', 30),
        botName: sanitizeText(item.botName || '맞춤 봇', 60),
        progress: Math.max(0, Math.min(100, Number(item.progress) || 0)),
        status: sanitizeText(item.status || '대기 중', 20)
      }))
    : currentConfig.queue;

  currentConfig = {
    acceptingOrders,
    remainingSlots,
    minDueDate,
    notice: { enabled: noticeEnabled, text: noticeText },
    queue
  };

  await saveConfig();
  return res.status(200).json({ message: '설정이 저장되었습니다.', config: currentConfig });
});

// 견적 신청 처리 핸들러
async function handleQuoteRequest(req, res) {
  const { discordTag, planSelect, dueDate, botDetails, optionsSummary, website_hp, startedAt } = req.body || {};

  // 허니팟 차단
  if (website_hp) {
    return res.status(200).json({ message: '접수 완료' });
  }

  // 비정상 초고속 매크로 제출 차단 (2.5초 미만)
  if (typeof startedAt === 'number') {
    const elapsed = Date.now() - startedAt;
    if (elapsed < 2500) {
      return res.status(400).json({ error: '입력 시간이 너무 짧습니다. 잠시 후 다시 시도해 주세요.' });
    }
  }

  if (!discordTag || typeof discordTag !== 'string' || discordTag.trim().length < 2 || discordTag.length > 50) {
    return res.status(400).json({ error: '올바른 디스코드 아이디를 입력해 주세요. (2~50자)' });
  }

  if (!planSelect || typeof planSelect !== 'string' || planSelect.length > 80) {
    return res.status(400).json({ error: '희망 플랜을 선택해 주세요.' });
  }

  if (!botDetails || typeof botDetails !== 'string' || botDetails.trim().length < 5 || botDetails.length > 1500) {
    return res.status(400).json({ error: '봇 기능 설명을 5자 이상 1,500자 이하로 입력해 주세요.' });
  }

  const safeTag = sanitizeText(discordTag, 50);
  const safePlan = sanitizeText(planSelect, 80);
  const safeDueDate = (dueDate && typeof dueDate === 'string' && dueDate.trim())
    ? sanitizeText(dueDate, 20)
    : '협의 가능';
  const safeOptions = optionsSummary ? sanitizeText(optionsSummary, 300) : '선택 없음';
  const safeDetails = sanitizeText(botDetails, 1000);

  if (!WEBHOOK_URL || !/^https:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\//.test(WEBHOOK_URL)) {
    console.error('DISCORD_WEBHOOK_URL 환경변수가 올바르지 않습니다.');
    return res.status(500).json({ error: '서버 웹훅 환경변수 설정 오류입니다. 관리자에게 문의하세요.' });
  }

  const fields = [
    { name: '👤 신청자 디스코드 ID', value: `\`${safeTag}\``, inline: true },
    { name: '💰 희망 플랜', value: safePlan, inline: true },
    { name: '📅 희망 납기일', value: safeDueDate, inline: true },
    { name: '🧩 추가 옵션 / 예상 견적', value: safeOptions.slice(0, 1000) },
    { name: '📝 요청 기능 상세', value: safeDetails.slice(0, 1000) }
  ];

  const payload = {
    username: '봇 개발 서버 견적 알림',
    content: `<@&${ROLE_ID}> 새로운 봇 제작 견적 문의가 도착했습니다!`,
    allowed_mentions: {
      parse: [],
      roles: [ROLE_ID]
    },
    embeds: [
      {
        title: '📩 맞춤형 디스코드 봇 견적 신청서',
        color: 5793266,
        fields,
        footer: {
          text: '봇 개발 서버 웹 견적 시스템'
        },
        timestamp: new Date().toISOString()
      }
    ]
  };

  try {
    const response = await fetch(WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (response.ok) {
      return res.status(200).json({ message: '견적 신청이 성공적으로 접수되었습니다.' });
    } else {
      const errText = await response.text();
      console.error('Discord Webhook Error:', response.status, errText);
      return res.status(502).json({ error: '디스코드 알림 전송에 실패했습니다.' });
    }
  } catch (err) {
    console.error('Server Fetch Error:', err);
    return res.status(500).json({ error: '서버 내부 오류가 발생했습니다.' });
  }
}

app.post('/api/quote', burstLimiter, quoteLimiter, handleQuoteRequest);
app.post('/api/inquiry', burstLimiter, quoteLimiter, handleQuoteRequest);

const PORT = process.env.PORT || 3000;
loadConfig().then(() => {
  app.listen(PORT, () => console.log(`보안 강화 백엔드 서버가 ${PORT}번 포트에서 실행 중입니다.`));
});
