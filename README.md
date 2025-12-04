## Практическое занятие№ 10. JWT-аутентификация: создание и проверка токенов. Middleware для авторизации
## Седова Мария Александровна, ЭФМО-01-25

# Краткое описание
Проект реализует микросервис аутентификации с тремя функциями:
1. JWT с RS256 алгоритмом и ротацией ключей - Используются RSA ключи с уникальными KID (Key ID) в заголовке токенов. JWKS endpoint (/.well-known/jwks.json) предоставляет 2 активных публичных ключа для верификации. Реализована поддержка как RS256 (рекомендуется), так и HS256 алгоритмов.
2. Rate limiting для защиты от брутфорса - Endpoint /api/v1/login защищен лимитом в 5 запросов за 5 минут на IP-адрес. При превышении возвращается ошибка 429 с заголовками X-RateLimit-*.
3. Единый формат ошибок и логирование - Все ошибки возвращаются в консистентном JSON формате {"error":"code", "message":"text", "path":"/endpoint"}. Логирование включает время выполнения, HTTP методы, пути, коды ответов и IP-адреса.
Дополнительные возможности: refresh токены, RBAC (admin/user роли), health checks.

## Окружение
- Go 1.21+
- Git
- jq (для удобного тестирования API)
- Postman

### Переменные окружения для сервера:
```
# Базовые настройки
export APP_PORT="8085"                    # Порт сервера
export JWT_ALGORITHM="RS256"              # Алгоритм: RS256 или HS256
export ACCESS_TOKEN_TTL="15m"             # Время жизни access токена
export REFRESH_TOKEN_TTL="168h"           # Время жизни refresh токена (7 дней)

# Rate limiting
export RATE_LIMIT="5"                     # Лимит запросов
export RATE_LIMIT_WINDOW="5m"             # Окно для rate limit
```

# Скриншоты/вставки вывода:
- успешный /login админа,
<img width="1280" height="514" alt="image" src="https://github.com/user-attachments/assets/117ab144-5f1d-4f5f-9547-17641e6ef07a" />

- успешный /login юзера,
- <img width="1280" height="524" alt="image" src="https://github.com/user-attachments/assets/8e696660-1ecb-4de3-99d7-867982ad9419" />

-	/me для admin,
-	<img width="1280" height="525" alt="image" src="https://github.com/user-attachments/assets/80a4bbbd-9a17-4508-8e79-023c21e821de" />

-	/admin/stats для admin,
-	<img width="1280" height="499" alt="image" src="https://github.com/user-attachments/assets/c9870772-583c-4874-8a7c-63dccced3470" />

-	403 для user на /admin/stats,
-	<img width="1280" height="469" alt="image" src="https://github.com/user-attachments/assets/e6c8f82d-a20d-49f9-889d-bb13a9bc7ba9" />

-	refresh-флоу (старый/новый access).
-	<img width="1280" height="754" alt="image" src="https://github.com/user-attachments/assets/d21f11ea-7980-4618-8c1b-2ae4311ac17d" />

# curl-прогоны
<img width="1280" height="718" alt="image" src="https://github.com/user-attachments/assets/f186dd19-1c7c-4732-9172-9ce5bac67296" />

```
echo "=== Happy-Path тестирование PZ10 Auth API ==="
echo "Сервер: http://37.230.117.32:8085"
echo ""

# 1. Health check - проверка доступности сервера
echo "1. Health Check:"
echo "Команда: curl -s http://37.230.117.32:8085/health"
curl -s http://37.230.117.32:8085/health
echo -e "\nОжидаемый ответ: {\"status\": \"ok\"}\n"

# 2. Логин администратора
echo "2. Логин администратора:"
echo "Команда: curl -s -X POST http://37.230.117.32:8085/api/v1/login \\"
echo "  -H \"Content-Type: application/json\" \\"
echo "  -d '{\"email\":\"admin@example.com\",\"password\":\"secret123\"}'"
ADMIN_RESPONSE=$(curl -s -X POST http://37.230.117.32:8085/api/v1/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"secret123"}')
echo "$ADMIN_RESPONSE"
ADMIN_ACCESS=$(echo "$ADMIN_RESPONSE" | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)
ADMIN_REFRESH=$(echo "$ADMIN_RESPONSE" | grep -o '"refresh_token":"[^"]*"' | cut -d'"' -f4)
echo -e "\nОжидаемый ответ: JSON с access_token и refresh_token\n"

# 3. Получение профиля администратора
echo "3. Получение профиля администратора:"
echo "Команда: curl -s http://37.230.117.32:8085/api/v1/me \\"
echo "  -H \"Authorization: Bearer \$TOKEN\""
curl -s http://37.230.117.32:8085/api/v1/me \
  -H "Authorization: Bearer $ADMIN_ACCESS"
echo -e "\nОжидаемый ответ: {\"id\":1,\"email\":\"admin@example.com\",\"role\":\"admin\"}\n"

# 4. Доступ к админской статистике
echo "4. Доступ к админской статистике:"
echo "Команда: curl -s http://37.230.117.32:8085/api/v1/admin/stats \\"
echo "  -H \"Authorization: Bearer \$TOKEN\""
curl -s http://37.230.117.32:8085/api/v1/admin/stats \
  -H "Authorization: Bearer $ADMIN_ACCESS"
echo -e "\nОжидаемый ответ: {\"users\":2,\"version\":\"1.0\",\"status\":\"active\"}\n"

# 5. Логин обычного пользователя
echo "5. Логин обычного пользователя:"
echo "Команда: curl -s -X POST http://37.230.117.32:8085/api/v1/login \\"
echo "  -H \"Content-Type: application/json\" \\"
echo "  -d '{\"email\":\"user@example.com\",\"password\":\"secret123\"}'"
USER_RESPONSE=$(curl -s -X POST http://37.230.117.32:8085/api/v1/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"secret123"}')
echo "$USER_RESPONSE"
USER_ACCESS=$(echo "$USER_RESPONSE" | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)
echo -e "\nОжидаемый ответ: JSON с access_token и refresh_token\n"

# 6. Пользователь получает свой профиль
echo "6. Пользователь получает свой профиль:"
echo "Команда: curl -s http://37.230.117.32:8085/api/v1/me \\"
echo "  -H \"Authorization: Bearer \$TOKEN\""
curl -s http://37.230.117.32:8085/api/v1/me \
  -H "Authorization: Bearer $USER_ACCESS"
echo -e "\nОжидаемый ответ: {\"id\":2,\"email\":\"user@example.com\",\"role\":\"user\"}\n"

# 7. ABAC: Пользователь получает свои данные (id=2)
echo "7. ABAC: Пользователь получает свои данные (id=2):"
echo "Команда: curl -s http://37.230.117.32:8085/api/v1/users/2 \\"
echo "  -H \"Authorization: Bearer \$TOKEN\""
curl -s http://37.230.117.32:8085/api/v1/users/2 \
  -H "Authorization: Bearer $USER_ACCESS"
echo -e "\nОжидаемый ответ: JSON с данными пользователя id=2\n"

# 8. ABAC: Администратор получает данные любого пользователя (id=2)
echo "8. ABAC: Администратор получает данные любого пользователя (id=2):"
echo "Команда: curl -s http://37.230.117.32:8085/api/v1/users/2 \\"
echo "  -H \"Authorization: Bearer \$ADMIN_TOKEN\""
curl -s http://37.230.117.32:8085/api/v1/users/2 \
  -H "Authorization: Bearer $ADMIN_ACCESS"
echo -e "\nОжидаемый ответ: JSON с данными пользователя id=2\n"

# 9. Обновление токенов (refresh)
echo "9. Обновление токенов (refresh):"
echo "Команда: curl -s -X POST http://37.230.117.32:8085/api/v1/refresh \\"
echo "  -H \"Content-Type: application/json\" \\"
echo "  -d '{\"refresh_token\":\"\$REFRESH_TOKEN\"}'"
curl -s -X POST http://37.230.117.32:8085/api/v1/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$ADMIN_REFRESH\"}"
echo -e "\nОжидаемый ответ: JSON с новой парой токенов\n"

# 10. Выход из системы
echo "10. Выход из системы:"
echo "Команда: curl -s -X POST http://37.230.117.32:8085/api/v1/logout \\"
echo "  -H \"Authorization: Bearer \$TOKEN\""
curl -s -X POST http://37.230.117.32:8085/api/v1/logout \
  -H "Authorization: Bearer $ADMIN_ACCESS"
echo -e "\nОжидаемый ответ: {\"message\":\"Successfully logged out\"}\n"

echo "=== Happy-Path тестирование завершено ==="
```
## Звёздочка
<img width="1280" height="786" alt="image" src="https://github.com/user-attachments/assets/847c10ce-6022-471c-80e9-f3037aa5539c" />

```
export APP_PORT=8085
export JWT_ALGORITHM=RS256
export RATE_LIMIT=5
export RATE_LIMIT_WINDOW=1m 

go run ./cmd/server > /tmp/test.log 2>&1 &
PID=$!
sleep 2

echo ""
echo "  RS256 с KID и ротацией ключей"
echo "--------------------------------"
echo "JWKS (должно быть 2 ключа):"
curl -s http://localhost:8085/.well-known/jwks.json | grep -o '"kid":' | wc -l | xargs echo "Ключей:"
curl -s http://localhost:8085/.well-known/jwks.json | grep '"kid"' | head -2

echo ""
echo "  Rate limit (5 попыток/минуту)"
echo "--------------------------------"
echo "Делаем 6 запросов с одного IP:"
for i in {1..6}; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" \
      -X POST http://localhost:8085/api/v1/login \
      -H "Content-Type: application/json" \
      -d '{"email":"test","password":"test"}')
    
    if [ $i -le 5 ]; then
        echo "  $i: HTTP $CODE"
    elif [ $i -eq 6 ] && [ "$CODE" = "429" ]; then
        echo "   $i: HTTP $CODE ← RATE LIMIT!"
    elif [ $i -eq 6 ]; then
        echo "   $i: HTTP $CODE (ожидался 429)"
    fi
done

echo ""
echo "  Единый формат ошибок"
echo "------------------------"
echo "401 ошибка:"
curl -s http://localhost:8085/api/v1/me | head -c 80
echo "400 ошибка:"
curl -s -X POST http://37.230.117.32:8085/api/v1/login \
  -H "Content-Type: application/json" \
  -d '{invalid json}'
echo ""
echo " Логирование (формат: [METHOD] PATH - STATUS - TIME):"
tail -3 /tmp/test.log

kill $PID 2>/dev/null
```

## Список ключевых файлов/директорий (дерево проекта).
<img width="730" height="783" alt="image" src="https://github.com/user-attachments/assets/943bf378-752b-4bf3-8665-649479a8159a" />

## Инструкция запуска (переменные окружения, команды).
Клонировать репозиторий
```
git clone https://github.com/your-username/pz10-auth.git
cd pz10-auth
```
Установить зависимости
```
go mod download
```
Сгенерировать RSA ключи (для RS256)
```
go run scripts/generate_keys.go
```
Запуск в режиме RS256 (рекомендуется):
```
export APP_PORT="8085"
export JWT_ALGORITHM="RS256"
export ACCESS_TOKEN_TTL="15m"
export REFRESH_TOKEN_TTL="168h"
export RATE_LIMIT="5"
export RATE_LIMIT_WINDOW="5m"
go run ./cmd/server
```
Запуск в режиме HS256:
```
export JWT_ALGORITHM="HS256"
export JWT_SECRET="your-very-secret-key-here"
export APP_PORT="8085"
export ACCESS_TOKEN_TTL="15m"
export REFRESH_TOKEN_TTL="168h"
export RATE_LIMIT="5"
export RATE_LIMIT_WINDOW="5m"
go run ./cmd/server
```

## Контрольные вопросы
1.	Что такое клеймы JWT и чем отличаются registered, public, private? Почему важно exp?
JWT (JSON Web Token) — это JSON-объект, в котором есть набор полей-клеймов (claims), описывающих «факты» о пользователе или токене.  
Типы клеймов:
- Registered claims — стандартные, зарезервированные в спецификации (iss, sub, aud, exp, iat, nbf). Они не обязательны, но их имена и смысл стандартизированы.
- Public claims — нестандартные, но публично регистрируемые либо просто общепринятые, чтобы избежать конфликтов имён (например, URI-неймспейс). Это бизнес-данные, которые не привязаны к конкретному приложению: role, email, given_name и т.п.
- Private claims — произвольные клеймы, о которых договорились только участники конкретной системы. Они не стандартизированы и могут конфликтовать по именам с чужими системами, если токен вдруг уйдёт за пределы своего контура.
Почему важен `exp`:
- Ограничивает время жизни токена, уменьшает окно для злоумышленника, украденный токен живёт недолго.
- Позволяет принудительно обновлять права: если у пользователя изменились роли/статусы, то через некоторый максимум (TTL токена) старые права «сгорают».
- Без exp токены становятся практически бессрочными, и их отзыв — сложная задача (нужно заводить чёрные списки и проверять каждый запрос).
  
2.	Чем stateless-аутентификация на JWT отличается от сессионных cookie на сервере? Плюсы/минусы.
# Сравнение аутентификации: Сессионные Cookies vs JWT

| Аспект | Сессионные Cookies (Stateful) | JWT (Stateless) |
|--------|-------------------------------|-----------------|
| **Хранение состояния** | Сервер хранит состояние сессий (Redis/БД/память) `session_id → user_data` | Сервер **не хранит** состояние. Проверяет только подпись и срок токена |
| **Механизм** | Cookie с `session_id` → сервер ищет в хранилище | Токен с подписью содержит все данные (claims) |
| **Плюсы** |  Легкий logout/отзыв (удалить сессию)<br> Права обновляются мгновенно<br> Централизованный контроль<br> Безопаснее при компрометации токена |  Легкое масштабирование (stateless)<br> Кросс-сервисное использование<br> Любой инстанс обработает запрос<br> Нет нагрузки на хранилище сессий |
| **Минусы** |  Нагрузка на хранилище сессий<br> Требует общего хранилища для масштабирования<br> Сложнее с микросервисами<br> Sticky sessions или shared store |  Сложный отзыв токенов<br> Устаревшие права живут до `exp`<br> Риск "толстых" токенов<br> Без blacklist уязвим при утечке |
| **Отзыв токенов** | Мгновенный (удалить сессию из хранилища) | Сложный: blacklist, короткий TTL, ротация ключей |
| **Масштабирование** | Требует: Redis cluster, sticky sessions, shared DB | Простое: любой инстанс, балансировка без состояний |

3.	Как устроена цепочка middleware и почему AuthZ должна идти после AuthN?	
В веб-фреймворках middleware обычно выполняются по цепочке*, в порядке, в котором они подключены:
  - Запрос приходит.
  - Middleware1 что-то делает (логирование, парсинг тела, CORS) и либо:
     - продолжает цепочку (вызывает `next()`),
     - либо возвращает ответ (обрывает цепочку).
  - Middleware2 (например, аутентификация).
  - Middleware3 (например, авторизация).
  - Обработчик маршрута.

**Почему AuthZ (Authorization) должна идти после AuthN (Authentication):**
 У AuthZ не будет достоверной информации о пользователе (`req.user` пуст или недостоверен). Можно случайно авторизовывать «гостя» как кого-то другого или, наоборот, срезать легитимный доступ.

4.	RBAC vs ABAC: когда что выбирать? Примеры.
**RBAC (Role-Based Access Control):**
Пользователю назначаются роли, ролям — разрешения. Пример:
  - Роль `HR` может читать/редактировать профили сотрудников.
  - Роль `Sales` может видеть только клиентов и свои сделки.

**Когда выбирать RBAC:**
- Структура прав простая и хорошо ложится на иерархию ролей.
- Организация небольшая или средняя, должности и ответственности стабильны.
- Трудно оправдать сложную систему политик.
- Примеры:
  - Внутренний CRM малого бизнеса: owner, manager, employee.
  - Админка SaaS с ролями admin, editor, viewer.

**ABAC (Attribute-Based Access Control):**
Решение принимается по набору атрибутов: атрибуты пользователя, атрибуты ресурса, контекст.
- Политика выглядит как правило: «Разрешить, если `user.department == 'HR'` и `resource.type == 'salary'` и `request.time < 18:00`».

**Когда выбирать ABAC:**
- Нужна тонкая детализация и контекст: дата/время, местоположение, тип устройства, тип данных.
- Бизнес-правила сложные, часто меняются.
- Большая организация с множеством сочетаний условий.
- Примеры:
  - Медицинская система: врач имеет доступ к карте пациента только, если он лечит этого пациента, находится в больнице и в рабочее время.

5.	Как безопасно хранить пароль и почему нужен bcrypt/argon2 вместо SHA-256? (коснитесь соли/pepper). 
Требования к хранению паролей:
  - Сервер никогда не хранит пароль в открытом виде.
  - Записывается только криптографический «отпечаток» (hash), желательно «медленный» и с защитой от перебора.

**Почему нельзя просто SHA-256:**
- Атака перебором (brute-force) на GPU/ASIC может делать миллиарды хешей в секунду.
- Если база утечёт, злоумышленник может очень быстро перебрать популярные пароли и радужные таблицы.

**Зачем нужны bcrypt / scrypt / Argon2:**
- Это специализированные password hashing functions, заточенные на защиту от перебора
- У Argon2 и scrypt — ещё и memory-hard (требуют много памяти), что сильно замедляет массовый перебор на GPU/ASIC.

**Соль (salt):**
- Случайная строка, уникальная для каждого пользователя/пароля, сохраняется вместе с хешем.
- Назначение:
  - Разрушает радужные таблицы и предрасчитанные базы.
  - Если два пользователя выбрали один и тот же пароль, их хеши будут разными.

**Pepper:**
- Дополнительный секрет (строка/ключ), общий для системы и не хранящийся в БД, а в конфигурации/secret storage.
- Схема: `hash = bcrypt(password + pepper, salt)` или аналогичный вариант на уровне приложения.
- Если БД утекла, но pepper хранится отдельно (например, в HSM), злоумышленник всё равно не имеет полноценных данных для перебора паролей.


