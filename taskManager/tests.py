# -*- coding: utf-8 -*-
"""Регресійні тести для виправлених вразливостей (РГР, варіант 21).

Кожен тест перевіряє одну з п'яти підтверджених вразливостей і має проходити
лише на виправленому коді. На початковому (вразливому) коді відповідний тест
завершується помилкою.
"""

import os
import tempfile

from django.test import TestCase, Client
from django.core.urlresolvers import reverse
from django.core.files.uploadedfile import SimpleUploadedFile
from django.contrib.auth.models import User
from django.utils import timezone

from taskManager.models import Project, Task, File
from taskManager.misc import store_uploaded_file


class SecurityRegressionTests(TestCase):

    def setUp(self):
        self.client = Client()
        cred = 'pass12345'  # тестовий пароль, не секрет
        self.user = User.objects.create_user('tester', password=cred)
        self.client.login(username='tester', password=cred)
        self.project = Project.objects.create(
            title='Proj', text='t', priority=1, start_date=timezone.now())
        self.project.users_assigned.add(self.user)

    # 1. SQL-ін'єкція у завантаженні файлів (CWE-89)
    def test_upload_name_is_not_sql_injectable(self):
        payload = "a'b"
        upload = SimpleUploadedFile('f.txt', b'data')
        response = self.client.post(
            reverse('taskManager:upload', args=[self.project.id]),
            {'name': payload, 'file': upload})
        # Лапка не ламає запит: немає помилки сервера, запис збережено як є.
        self.assertEqual(response.status_code, 302)
        self.assertTrue(File.objects.filter(name=payload).exists())

    # 2. Ін'єкція команд ОС у завантаженні файлів (CWE-78)
    def test_store_uploaded_file_does_not_run_shell(self):
        src = tempfile.NamedTemporaryFile(delete=False)
        src.write(b'data')
        src.close()

        marker_dir = tempfile.mkdtemp()
        marker = os.path.join(marker_dir, 'pwned')
        title = 'evil; touch ' + marker

        class FakeUpload(object):
            def __init__(self, path):
                self._path = path

            def temporary_file_path(self):
                return self._path

        stored = store_uploaded_file(title, FakeUpload(src.name))

        # Стороння команда не виконалась: файла-маркера немає.
        self.assertFalse(os.path.exists(marker))

        # Прибрати збережений файл.
        saved = os.path.join(
            os.path.dirname(os.path.realpath(__file__)),
            'static', 'taskManager', 'uploads', os.path.basename(title))
        if os.path.exists(saved):
            os.remove(saved)

    # 3. Збережений XSS у завданнях (CWE-79)
    def test_task_details_escapes_html(self):
        task = Task.objects.create(
            project=self.project, title='<script>alert(1)</script>',
            text='<script>alert(2)</script>', start_date=timezone.now())
        task.users_assigned.add(self.user)
        response = self.client.get(reverse(
            'taskManager:task_details', args=[self.project.id, task.id]))
        self.assertNotContains(response, '<script>alert(1)</script>')
        self.assertContains(response, '&lt;script&gt;')

    # 4. Відображений XSS у пошуку (CWE-79)
    def test_search_escapes_query(self):
        response = self.client.get(
            reverse('taskManager:search'),
            {'q': '<script>alert(3)</script>'})
        self.assertNotContains(response, '<script>alert(3)</script>')

    # 5. Збережений XSS через ім'я користувача (CWE-79)
    def test_username_is_escaped_on_profile(self):
        self.user.username = '<script>alert(4)</script>'
        self.user.save()
        response = self.client.get(reverse(
            'taskManager:profile_view', args=[self.user.id]))
        self.assertNotContains(response, '<script>alert(4)</script>')
        self.assertContains(response, '&lt;script&gt;')
