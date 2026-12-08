const express = require('express');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// 실제 웹훅 주소는 환경변수(.env 또는 Render 대시보드)에서 불러옵니다.
const WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL;

app.get('/', (req, res) => {
  res.send('봇 개발 서버 백엔드 API가 정상 작동 중입니다.');
});

app.post('/api/quote', async (req, res) => {
  const { discordTag, planSelect, botDetails } = req.body;

  if (!discordTag || !botDetails) {
    return res.status(400).json({ error: '필수 항목이 누락되었습니다.' });
  }

  if (!WEBHOOK_URL) {
    return res.status(500).json({ error: '서버에 웹훅 URL이 설정되지 않았습니다.' });
  }

  const payload = {
    username: '봇 개발 서버 견적 알림',
    embeds: [
      {
        title: '📩 새로운 봇 제작 견적 문의가 도착했습니다!',
        color: 5793266,
        fields: [
          { name: '👤 신청자 디스코드 ID', value: discordTag, inline: true },
          { name: '💰 희망 플랜', value: planSelect || '미선택', inline: true },
          { name: '📝 요청 기능 상세', value: botDetails }
        ],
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
      res.status(200).json({ message: '성공' });
    } else {
      res.status(500).json({ error: '디스코드 전송 실패' });
    }
  } catch (err) {
    res.status(500).json({ error: '서버 오류 발생' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`서버가 ${PORT}번 포트에서 실행 중입니다.`));
