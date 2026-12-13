# Eldorado → Shopify: синхронизация остатков

Отдельный сервис на Python (Flask). Раз в сутки он проходит по всем товарам Shopify с тегом
`eldorado-import`, открывает сохранённую страницу товара на Eldorado, берёт оттуда остаток,
записывает его в Shopify и ставит товару статус ACTIVE или DRAFT. **Цены не меняются.**

Логика перенесена из Node-приложения (`shopify-app/app/services/eldorado-sync.server.js`) без изменений.

## Логика

1. Выбираются товары с тегом `eldorado-import` (`SYNC_TAG`) и все их варианты.
2. Склад берётся из `SHOPIFY_LOCATION_ID`. Если переменная пустая, используется первый активный склад.
3. Невидимый Chrome (Selenium) входит в аккаунт Eldorado.
4. Для каждого варианта:
   - если нет SKU или выключен Track quantity, вариант пропускается;
   - открывается ссылка из метаполя `eldorado.source_url`;
   - SKU на странице сверяется с SKU в Shopify (префикс `EL` в Shopify отбрасывается);
   - с текста страницы снимается количество: `N Available`, `N In Stock` или `Out of stock` = 0;
   - в Shopify записывается `available` на склад, абсолютным значением.
   - При сбоях связи делаются ещё 2 попытки, через 5 и 10 секунд. Если браузер упал, он перезапускается.
5. Статус товара:

| Ситуация | Статус |
|---|---|
| У любого варианта битая, пустая или `replace-me` ссылка, либо не найдено количество | DRAFT |
| Хоть один вариант не проверен по другой причине (Track quantity выключен, SKU не совпал, сбой связи) | не меняется |
| Все варианты проверены, хоть у одного остаток > 0 | ACTIVE |
| Все варианты проверены, у всех 0 | DRAFT |

### Расписание и защита от сбоев

- Встроенный планировщик раз в 15 минут проверяет, пора ли запускаться. Запуск идёт, если с конца
  последнего настоящего (не тестового) запуска прошло `SYNC_INTERVAL_HOURS` часов.
- Если запуск упал целиком (например, не прошёл вход в Eldorado), следующая попытка будет через 1 час.
- Пока запуск работает, он постоянно отмечается в базе. Если сервер перезапустился посреди работы,
  через 15 минут без отметок запуск закрывается со статусом `interrupted`, и следующий начнётся сам.
- Одновременно может идти только один запуск.
- История (последние 30 запусков и все строки по каждому варианту) хранится в PostgreSQL.

## Файлы

| Файл | Назначение |
|---|---|
| `index.py` | весь сервис |
| `requirements.txt` | зависимости |
| `.env.example` | список переменных окружения |
| `tests/test_rules.py` | тесты правил: `python -m unittest discover tests` |

## Деплой на seenode

### 1. База данных
В seenode создайте **PostgreSQL** (Databases). Скопируйте строку подключения в `DATABASE_URL`.
Таблицы создадутся сами при первом старте.

### 2. Приложение в Shopify
Нужно отдельное приложение, чтобы не трогать текущее Node-приложение.

1. Создайте приложение в Shopify Dev Dashboard (dev.shopify.com) и выпустите версию с настройками:
   - **App URL:** `https://<ваш-сервис>.seenode.app/`
   - **Redirect URL:** `https://<ваш-сервис>.seenode.app/auth/callback`
   - **Scopes:** `read_products,write_products,read_inventory,write_inventory,read_locations`
   - **Embed app in Shopify admin:** включено
2. Client ID положите в `CLIENT_ID`, Client secret — в `API_SECRET`.
3. Distribution → Custom distribution → домен магазина → получите ссылку установки.

### 3. Сервис
Web Service из Git-репозитория с этой папкой.

- **Build command:**
  ```
  apt-get update && apt-get install -y chromium chromium-driver && pip install -r requirements.txt
  ```
- **Start command:**
  ```
  gunicorn index:app --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:80
  ```
  Нужен **ровно 1 worker**: планировщик живёт внутри процесса.
- **Port:** `80` (как в start command).
- **Тариф:** Chrome требует памяти. Берите инстанс минимум с **1 GB RAM**; на 512 MB Chrome может падать.
- **Переменные окружения:** всё из `.env.example`. Для Chrome, установленного через apt:
  ```
  CHROME_BIN=/usr/bin/chromium
  CHROMEDRIVER_PATH=/usr/bin/chromedriver
  ```

Если seenode не даёт ставить пакеты через `apt-get`, уберите эту часть из build command и оставьте
`CHROME_BIN` и `CHROMEDRIVER_PATH` пустыми. Тогда Selenium сам скачает Chrome при первом запуске;
для этого в образе должны быть системные библиотеки Chrome. Проверка — пункт 5.

### 4. Установка в магазин
Откройте ссылку установки из шага 2.3 и подтвердите. После установки приложение появится в
админке Shopify со страницей статуса и кнопками **Run sync now** и **Dry run (no changes)**.

### 5. Проверка после деплоя
```
# Сервис жив
curl https://<сервис>/health

# Chrome запускается и вход в Eldorado работает
curl -H "Authorization: Bearer $SYNC_SECRET" "https://<сервис>/api/check-browser?login=1"

# Тестовый прогон на 5 вариантах без записи в Shopify
curl -X POST https://<сервис>/api/sync \
  -H "Authorization: Bearer $SYNC_SECRET" -H "Content-Type: application/json" \
  -d '{"dry_run": true, "limit": 5}'

# Статус и последний запуск
curl -H "Authorization: Bearer $SYNC_SECRET" https://<сервис>/api/status
```

## HTTP-эндпоинты

| Метод и путь | Что делает | Доступ |
|---|---|---|
| `GET /` | страница статуса внутри админки Shopify | подпись Shopify (HMAC) |
| `GET /install?shop=…` | установка через OAuth | — |
| `GET /auth/callback` | завершение OAuth, сохранение токена | HMAC + state |
| `POST /admin/run` | кнопки «Run sync now» / «Dry run» | подписанный токен страницы |
| `POST /api/sync` | запуск: `{"shop"?, "dry_run"?, "limit"?}` | `Bearer SYNC_SECRET` |
| `GET /api/status` | следующий запуск и последний результат | `Bearer SYNC_SECRET` |
| `GET /api/check-browser?login=1` | проверка Chrome и входа в Eldorado | `Bearer SYNC_SECRET` |
| `GET /api/outbound-ip` | внешний IP сервера (для IP allowlist в Shopify) | `Bearer SYNC_SECRET` |
| `POST /webhooks/app-uninstalled` | удаление токена при удалении приложения | HMAC вебхука |
| `GET /health` | проверка, что сервис жив | — |

## Важно

- **Не запускайте синхронизацию одновременно здесь и в Node-приложении.** Когда этот сервис заработает,
  не нажимайте синхронизацию в старом приложении и не настраивайте для него cron.
- Файловая система seenode стирается при перезапуске, поэтому всё хранится только в PostgreSQL.
- Токен Shopify запрашивается как истекающий (`expiring=1`) и обновляется автоматически.
