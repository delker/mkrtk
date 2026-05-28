#!/usr/bin/env python3
"""
Мониторинг несанкционированных попыток доступа к роутеру Mikrotik через API.
Выводит в консоль информацию о попытках доступа: IP-адрес, порт, время, статус.
"""

import routeros_api
import time
from datetime import datetime
from typing import Set, Dict, Any

# Конфигурация подключения к Mikrotik
MIKROTIK_HOST = '192.168.88.1'  # Замените на IP вашего роутера
MIKROTIK_USER = 'admin'         # Замените на ваше имя пользователя
MIKROTIK_PASSWORD = 'password'  # Замените на ваш пароль
MIKROTIK_PORT = 8728            # Порт API (по умолчанию 8728 для HTTP-API)

# Интервал опроса логов (секунды)
POLL_INTERVAL = 5

# Известные доверенные IP-адреса (добавьте свои)
TRUSTED_IPS: Set[str] = {
    '192.168.88.1',    # Сам роутер
    '192.168.88.2',    # Пример доверенного устройства
    # Добавьте другие доверенные IP
}


class MikrotikLoginMonitor:
    """Класс для мониторинга попыток входа в Mikrotik."""
    
    def __init__(self, host: str, user: str, password: str, port: int = 8728):
        self.host = host
        self.user = user
        self.password = password
        self.port = port
        self.connection = None
        self.last_log_time = None
        self.seen_events: Set[str] = set()
        
    def connect(self) -> bool:
        """Подключение к роутеру Mikrotik."""
        try:
            self.connection = routeros_api.RouterOsApiPool(
                self.host,
                username=self.user,
                password=self.password,
                port=self.port,
                plaintext_login=True  # Для старых версий RouterOS используйте False
            )
            print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Успешное подключение к {self.host}")
            return True
        except Exception as e:
            print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Ошибка подключения: {e}")
            return False
    
    def disconnect(self):
        """Отключение от роутера."""
        if self.connection:
            self.connection.disconnect()
            print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Отключено от {self.host}")
    
    def get_login_logs(self) -> list:
        """Получение логов входа из системы."""
        try:
            api = self.connection.get_api()
            log_resource = api.get_resource('/log')
            
            # Получаем логи, связанные с входом в систему
            # Фильтруем по темам: login, info, error
            logs = log_resource.call('print', {
                '?topics': 'login',
                '?message': 'logged in by|failure|invalid',
                '=backward': 'true',
                '=count': '100'
            })
            
            return list(logs)
        except Exception as e:
            print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Ошибка получения логов: {e}")
            return []
    
    def parse_log_entry(self, log_entry: Dict[str, Any]) -> Dict[str, Any]:
        """Разбор записи лога для извлечения информации о попытке входа."""
        message = log_entry.get('message', '')
        timestamp = log_entry.get('time', '')
        topics = log_entry.get('topics', '')
        
        result = {
            'timestamp': timestamp,
            'message': message,
            'ip_address': None,
            'port': None,
            'status': None,
            'username': None
        }
        
        # Парсим различные форматы сообщений Mikrotik
        # Формат 1: "new login by admin via telnet 192.168.88.2"
        # Формат 2: "failure for admin from 10.0.0.5 via ssh"
        # Формат 3: "invalid user test from 192.168.1.100 via http"
        
        message_lower = message.lower()
        
        # Извлекаем IP-адрес (простой паттерн)
        import re
        ip_pattern = r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'
        ip_matches = re.findall(ip_pattern, message)
        if ip_matches:
            result['ip_address'] = ip_matches[0]
        
        # Определяем статус входа
        if 'failure' in message_lower or 'failed' in message_lower:
            result['status'] = 'FAILED'
        elif 'invalid' in message_lower:
            result['status'] = 'INVALID_USER'
        elif 'logged in' in message_lower or 'new login' in message_lower:
            result['status'] = 'SUCCESS'
        else:
            result['status'] = 'UNKNOWN'
        
        # Извлекаем порт/протокол
        protocols = ['telnet', 'ssh', 'http', 'https', 'ftp', 'api', 'winbox']
        for protocol in protocols:
            if protocol in message_lower:
                result['port'] = protocol.upper()
                break
        
        # Извлекаем имя пользователя
        user_patterns = [
            r'by (\w+)',
            r'for (\w+)',
            r'user (\w+)',
            r'admin'
        ]
        for pattern in user_patterns:
            match = re.search(pattern, message, re.IGNORECASE)
            if match:
                result['username'] = match.group(1)
                break
        
        return result
    
    def is_unauthorized(self, log_entry: Dict[str, Any]) -> bool:
        """Проверка, является ли попытка входа несанкционированной."""
        ip = log_entry.get('ip_address')
        status = log_entry.get('status')
        
        # Несанкционированная попытка: неудачный вход или вход с недоверенного IP
        if status in ['FAILED', 'INVALID_USER']:
            return True
        
        # Успешный вход с недоверенного IP тоже может быть подозрительным
        if ip and ip not in TRUSTED_IPS and status == 'SUCCESS':
            return True
        
        return False
    
    def monitor(self):
        """Основной цикл мониторинга."""
        print("\n" + "="*70)
        print("МОНИТОРИНГ ПОПЫТОК ДОСТУПА К MIKROTIK")
        print("="*70)
        print(f"Роутер: {self.host}:{self.port}")
        print(f"Доверенные IP: {', '.join(TRUSTED_IPS) if TRUSTED_IPS else 'Нет'}")
        print(f"Интервал опроса: {POLL_INTERVAL} сек")
        print("="*70)
        print("Ожидание событий...\n")
        
        while True:
            try:
                logs = self.get_login_logs()
                
                for log_entry in logs:
                    # Создаем уникальный ключ для события
                    event_key = f"{log_entry.get('time', '')}-{log_entry.get('message', '')}"
                    
                    # Пропускаем уже обработанные события
                    if event_key in self.seen_events:
                        continue
                    
                    self.seen_events.add(event_key)
                    
                    parsed = self.parse_log_entry(log_entry)
                    
                    # Проверяем на несанкционированный доступ
                    if self.is_unauthorized(parsed):
                        self.print_alert(parsed)
                
                # Очищаем множество старых событий (оставляем последние 1000)
                if len(self.seen_events) > 1000:
                    self.seen_events = set(list(self.seen_events)[-1000:])
                
                time.sleep(POLL_INTERVAL)
                
            except KeyboardInterrupt:
                print("\n\nМониторинг остановлен пользователем")
                break
            except Exception as e:
                print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Ошибка в цикле мониторинга: {e}")
                time.sleep(POLL_INTERVAL)
    
    def print_alert(self, log_data: Dict[str, Any]):
        """Вывод предупреждения о несанкционированной попытке доступа."""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        print("\n" + "!"*70)
        print(f"⚠️  НЕСАНКЦИОНИРОВАННАЯ ПОПЫТКА ДОСТУПА")
        print("!"*70)
        print(f"📅 Время обнаружения: {timestamp}")
        print(f"🌍 IP-адрес:         {log_data.get('ip_address', 'Не определен')}")
        print(f"🔌 Порт/Протокол:    {log_data.get('port', 'Не определен')}")
        print(f"👤 Пользователь:     {log_data.get('username', 'Не определен')}")
        print(f"📊 Статус:           {log_data.get('status', 'Неизвестно')}")
        print(f"💬 Сообщение:        {log_data.get('message', 'Нет данных')}")
        print("!"*70 + "\n")


def main():
    """Точка входа программы."""
    monitor = MikrotikLoginMonitor(
        host=MIKROTIK_HOST,
        user=MIKROTIK_USER,
        password=MIKROTIK_PASSWORD,
        port=MIKROTIK_PORT
    )
    
    if not monitor.connect():
        print("Не удалось подключиться к роутеру. Проверьте настройки.")
        return
    
    try:
        monitor.monitor()
    finally:
        monitor.disconnect()


if __name__ == '__main__':
    main()
