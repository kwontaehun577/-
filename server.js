const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();

// 1. 보안 HTTP 헤더 설정 (XSS, 클릭재킹 등 방어)
app.use(helmet());

// 2. CORS 설정 (필요시 origin에 배포된 Vercel 도메인만 허용하도록 제한 가능)
const allowedOrigin = process.env.ALLOWED_ORIGIN || '*';
app.use(cors({
  origin: allowedOrigin,
  methods: ['POST', 'GET', 'OPTIONS']
}));

// 3. 요청 본문 크기 제한 (대용량 페이로드 공격 방어)
app.use(express.json({ limit: '10kb' }));

// 4. 스팸 및 도배 방지 Rate Limiter (IP당 15분에 최대 5회 신청 제한)
const quoteLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: '요청이 너무 많습니다. 15분 후에 다시 시도해 주세요.' }
});

const WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL;
const ROLE_ID = '1513906239661150419';

// 헬스 체크용 기본 경로 (Render 서버 상태 확인용)
app.get('/', (req, res) => {
  res.status(200).json({ status: 'ok', service: '봇 개발 서버 API' });
});

app.post('/api/quote', quoteLimiter, async (req, res) => {
  const { discordTag, planSelect, dueDate, botDetails, website_hp } = req.body;

  // 5. 허니팟(Honeypot) 봇 차단: 숨겨진 필드에 값이 들어오면 자동화 스팸 봇으로 간주
  if (website_hp) {
    return res.status(200).json({ message: '접수 완료' });
  }

  // 6. 서버 측 엄격한 입력값 검증 및 길이 제한
  if (!discordTag || typeof discordTag !== 'string' || discordTag.trim().length < 2 || discordTag.length > 50) {
    return res.status(400).json({ error: '올바른 디스코드 아이디를 입력해 주세요. (2~50자)' });
  }

  if (!planSelect || typeof planSelect !== 'string' || planSelect.length > 50) {
    return res.status(400).json({ error: '희망 플랜을 선택해 주세요.' });
  }

  if (!botDetails || typeof botDetails !== 'string' || botDetails.trim().length < 5 || botDetails.length > 1500) {
    return res.status(400).json({ error: '봇 기능 설명을 5자 이상 1,500자 이하로 입력해 주세요.' });
  }

  const safeTag = discordTag.trim();
  const safePlan = planSelect.trim();
  const safeDueDate = (dueDate && typeof dueDate === 'string' && dueDate.trim()) ? dueDate.trim().slice(0, 20) : '협의 가능';
  // 디스코드 @everyone / @here 악용 방지를 위해 제로 너비 공백 삽입
  const safeDetails = botDetails.trim().replace(/@(everyone|here)/gi, '@\u200b$1');

  if (!WEBHOOK_URL) {
    console.error('DISCORD_WEBHOOK_URL 환경변수가 설정되지 않았습니다.');
    return res.status(500).json({ error: '서버 환경변수 설정 오류입니다. 관리자에게 문의하세요.' });
  }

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
        fields: [
          { name: '👤 신청자 디스코드 ID', value: `\`${safeTag}\``, inline: true },
          { name: '💰 희망 플랜', value: safePlan, inline: true },
          { name: '📅 희망 납기일', value: safeDueDate, inline: true },
          { name: '📝 요청 기능 상세', value: safeDetails }
        ],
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
      res.status(200).json({ message: '견적 신청이 성공적으로 접수되었습니다.' });
    } else {
      const errText = await response.text();
      console.error('Discord Webhook Error:', response.status, errText);
      res.status(502).json({ error: '디스코드 알림 전송에 실패했습니다.' });
    }
  } catch (err) {
    console.error('Server Fetch Error:', err);
    res.status(500).json({ error: '서버 내부 오류가 발생했습니다.' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`보안 강화 백엔드 서버가 ${PORT}번 포트에서 실행 중입니다.`));
