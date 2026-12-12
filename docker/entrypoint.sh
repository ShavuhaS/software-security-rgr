#!/bin/sh
set -e

# Тестові дані завантажуються лише в нову базу, щоб перезапуск не затирав зміни.
if [ ! -f db.sqlite3 ]; then
    python manage.py migrate --noinput
    python manage.py loaddata fixtures/*
fi

# Локальний SMTP для Forgot password
python -u -m smtpd -n -c DebuggingServer 127.0.0.1:1025 &

exec python manage.py runserver 0.0.0.0:8000
