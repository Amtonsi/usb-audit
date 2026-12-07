"""Проверяем автономный отчёт в Chromium, не устанавливая сборщик USB-Audit."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BROWSER_JS = r"""
function check(value,message){if(!value)throw new Error(message)}
function rows(id){return document.querySelectorAll('#'+id+' tbody tr').length}
function find(text){$('search').value=text;filterReport()}
try{
    if(document.title==='Архив'){
        check(rows('devices')===0 && rows('archives')===1,'Действия с архивами без носителей');
        check(!$('archive-scope-note').hidden && $('outgoing').hidden,'Отдельный архив');
    }else if(meta.scope==='damaged'){
        check(rows('sessions')===1,'Запись о подключении потеряна из-за соседней строки');
        check(rows('files')===2,'Пропущены целые записи вокруг разрыва UTF-8');
        const paths=$('files').tBodies[0].textContent;
        check(paths.includes('до-�.txt') && paths.includes('после-😀.txt'),'Целые символы по обе стороны блока сохранены');
        check($('alarm').textContent.includes('пропущено записей: 1'),'Повреждённая строка указана в диагностике');
    }else if(meta.scope==='recovered-access'){
        find('RECOVERED-ACCESS');
        const history=$('sessions').tBodies[0].rows[0].cells[2];
        check(history.querySelector('.status')?.textContent==='Открыт','Устаревший отказ остался текущим статусом');
        check(history.querySelector('details')?.textContent.includes('Доступ к СНИ запрещён'),'Исторический отказ потерян');
        find('NEWER-DENIAL');
        check($('sessions').tBodies[0].rows[0].cells[2].querySelector('.status')?.textContent==='Доступ к СНИ запрещён',
              'Чтение до отказа не опровергает более поздний отказ');
    }else if(meta.scope==='denials'){
        find('DENIED-ID');
        check(rows('devices')===1 && rows('sessions')===1,'Отдельная попытка без тома');
        const history=$('sessions').tBodies[0].rows[0];
        check(history.cells[2].textContent.includes('Доступ к СНИ запрещён') &&
              history.cells[0].textContent.includes('Время регистрации запрета') &&
              history.cells[2].querySelectorAll('details div').length===1,'Статус, время и устранение повтора');
        const reason=history.cells[2].querySelector('details');
        reason.querySelector('summary').click();
        check(reason.isConnected && reason.open,'Denial details expand without rebuilding the session row');
        reason.querySelector('summary').click();
        check(reason.isConnected && !reason.open,'Denial details collapse again');
        check($('serial').textContent==='S-42' && $('device-id').textContent==='DENIED-ID','ID и серийный номер');
        find('PARTIAL-ARCHIVE');
        check(rows('sessions')===1 && $('sessions').tBodies[0].textContent.includes('Время регистрации запрета'),
              'Архив сохранил отказ без записи о начале сеанса');
        find('DENIED-ATTACHED');
        check(rows('sessions')===1 && $('sessions').tBodies[0].textContent.includes('Извлечён') &&
              $('sessions').tBodies[0].textContent.includes('Доступ к СНИ запрещён'),'Запрет сохранён после извлечения');
    }else if(meta.scope==='reconnected'){
        find('SERIAL-A');
        check($('devices').tBodies[0].rows[0].cells[5].textContent==='Извлечён','Старый сеанс скрывает подтверждённое извлечение');
        const history=[...$('sessions').tBodies[0].rows];
        check(history.length===2 && history[0].cells[2].textContent==='Извлечён' &&
              history[1].cells[2].textContent.includes('Не определено') &&
              history[1].cells[1].textContent==='Не зафиксировано','Нельзя приписывать старому сеансу точное извлечение');
        $('from').value='2026-11-25';$('to').value='2026-11-25';filterReport();
        check(rows('sessions')===1,'Старый сеанс попал в день следующего подключения');
        $('from').value='2026-11-26';$('to').value='2026-11-26';filterReport();
        check(rows('devices')===0,'Завершившиеся подключения попали в последующий день');
        find('SERIAL-B');
        check(rows('devices')===1 && $('devices').tBodies[0].rows[0].cells[5].textContent==='Открыт',
              'Другой носитель должен остаться открытым');
    }else if(meta.scope==='midnight'){
        const wanted=['уведомление.txt','аудит.txt','точная-связь.txt','по-времени.txt'];
        for(const day of ['2026-11-24','2026-11-25']){
            $('from').value=day;$('to').value=day;filterReport();
            const paths=[...$('files').tBodies[0].rows].map(r=>r.cells[3].textContent);
            check(paths.length===4 && wanted.every(name=>paths.includes('E:\\'+name)),
                  'Исчезли операции при отборе по дате '+day+' '+paths.join(', '));
        }
    }else if(meta.scope==='shell'){
        const transfers=[...$('transfers').tBodies[0].rows];
        const into=transfers.find(r=>r.cells[0].textContent.includes('Компьютер → USB'));
        const out=transfers.find(r=>r.cells[0].textContent.includes('USB → компьютер'));
        check(transfers.length===2 && into && out,'Оба направления операций Проводника');
        check(into.cells[1].textContent==='C:\\Папка\\ноль.txt' && into.cells[2].textContent==='H:\\ноль.txt' &&
              out.cells[1].textContent==='H:\\ноль.txt' && out.cells[2].textContent==='D:\\Приём\\ноль.txt','Исходный и конечный пути');
        check(into.cells[3].textContent.includes('Команда «Копировать»') && out.cells[3].textContent.includes('Команда «Переместить»') &&
              out.cells[3].textContent.includes('Shell-Core 18905') && out.cells[3].textContent.includes('по NTFS') &&
              out.cells[4].textContent.includes('PID 321'),'Команда, проверка NTFS и источник события Windows');
        check(!out.textContent.includes('SHA-256') && !into.textContent.includes('Содержимое совпало'),'Без хеша не заявляется проверка содержимого');
        check(rows('files')===1 && $('files').textContent.includes('Копирование на USB из каталога') &&
              $('files').textContent.includes('C:\\Папка') && !$('files').textContent.includes('Совпали события чтения'),'Команда видна при утраченном начале сеанса');
        const cmd=$('shell-commands').tBodies[0].rows[0];
        check(rows('shell-commands')===1 && cmd.cells[1].textContent==='H:\\частный.txt' &&
              cmd.cells[2].textContent==='C:\\Private\\частный.txt' && cmd.cells[3].textContent==='Команда «Переместить»',
              'Название команды в строке с исходником и назначением');
        check($('total-files').textContent==='1' && $('transfer-caption').textContent==='2 из 2','Команды исключены из итогов');
        find('Private');check(rows('shell-commands')===1 && !$('command-results').hidden && rows('files')===0 &&
              rows('transfers')===0 && rows('devices')===1 && $('empty-transfers').textContent.includes('Команды Проводника'),'Поиск по недоступному назначению');
        find('Папка');check($('command-results').hidden && rows('shell-commands')===0,'Скрыта таблица без подходящих команд');
        find('прежняя-папка');check(rows('devices')===1 && rows('shell-commands')===1 && rows('files')===0 &&
              rows('transfers')===0 && Number.isFinite(sessions.get(selectedSession).recent),'Сеанс состоит только из команды без подтверждения');
        $('from').value='2031-01-01';filterReport();check(rows('devices')===0 && $('outgoing').hidden,'Ограничение команд по датам');
    }else if(document.title==='История'){
        check(selectedSession==='empty-16' && rows('transfers')===0 && rows('files')===0,'Пустое последнее подключение');
        const jump=$('empty-transfers').querySelector('button');
        check(jump && jump.textContent.includes('Открыть подключение'),'Переход из пустого подключения');
        jump.click();
        check(selectedSession==='prior' && page.session===1 && rows('files')===1 && rows('transfers')===0,'Переход к прошлой записи на другой странице');
        check($('empty-transfers').textContent.includes('Исходный путь установить не удалось') &&
            $('files').textContent.includes('перезапись.txt'),'Пояснение к реальной записи без исходного пути');
        $('from').value='2026-11-25';filterReport();
        check(!$('empty-transfers').querySelector('button'),'Переход учитывает период');
        $('reset').click();find('перезапись.txt');
        check(selectedSession==='prior' && rows('files')===1 && rows('transfers')===0,'Поиск находит историческую запись без ложного переноса');
    }else{
        check(rows('sessions')===2 && rows('transfers')===10,'Два направления передачи и дедупликация');
        const ops=[...$('files').tBodies[0].rows];
        check(ops.length===8,'Группировка записи с USB-уведомлениями и повторное создание');
        const removed=ops.find(row=>row.textContent.includes('Удалено с носителя'));
        check(removed && removed.cells[1].textContent==='Не определена' && removed.cells[4].textContent==='—','Отдельное удаление без вымышленного автора');
        const created=ops.find(row=>row.textContent.includes('Копирование на USB из каталога') && row.textContent.includes('Windows Security'));
        check(created && created.textContent.includes('writer.exe') && created.textContent.includes('C:\\Работа\\Сметы') &&
            created.cells[3].textContent.includes('E:\\документ.txt'),'Исходная папка в строке создания по ID записи Windows');
        check(created.cells[1].textContent==='writer','Запись Windows определяет УЗ строки создания');
        const auditTime=Date.parse('2026-11-24T08:01:00Z');
        const notification={time:auditTime+4200,volumeChange:'created',change:'Создано на носителе',action:'Создано на носителе',path:'E:\\qa.txt'};
        const etw={time:auditTime,change:'Запись данных',path:'\\Device\\HarddiskVolume55\\qa.txt',account:'LAB\\writer',actorSid:'S-1-5-21-1',accountSource:'processToken'};
        const qaSession={volumes:[{letter:'E:',paths:['\\Device\\HarddiskVolume55']}],roots:new Set(),transfers:[],items:[notification,etw]};
        const withOwner=groupChanges(qaSession);
        check(withOwner.length===1 && withOwner[0].account===etw.account && withOwner[0].accountSource==='processToken','ETW owner on merged write with delayed notification');
        qaSession.items.push({...etw,account:'LAB\\operator',actorSid:'S-1-5-21-2',accountSource:'',process:'explorer.exe'});
        check(groupChanges(qaSession)[0].account==='LAB\\operator','Security write takes priority over process owner');
        const probable=ops.find(row=>row.textContent.includes('Вероятное копирование на USB') && row.textContent.includes('C:\\План'));
        check(probable && probable.textContent.includes('C:\\План') && !probable.textContent.includes('SHA-256'),'Запись без хеша помечена вероятной');
        check(ops.filter(row=>row.textContent.includes('C:\\Черновики')).length===1,'Повторное создание с другим источником по UID');
        find('etw-папка');check(rows('files')===2 && rows('transfers')===2,'Результат ETW в истории со связанным уведомлением и без него');
        check($('transfers').textContent.includes('ядра Windows (ETW)') && $('transfers').textContent.includes('PID 250'),
            'Основание ETW и ID процесса');
        check($('transfers').textContent.includes('Чтение — ETW, запись — Windows Security 4663'),
            'Смешанная пара не приписывает запись ядру');
        find('сметы');check(rows('files')===1 && rows('transfers')===1,'Поиск исходного каталога');
        const inbound=$('transfers').tBodies[0].rows[0];
        check(inbound.cells[0].textContent.includes('Компьютер → USB') &&
            inbound.cells[1].textContent==='C:\\Работа\\Сметы\\документ.txt' && inbound.cells[2].textContent==='E:\\документ.txt',
            'Направление и полные пути копирования на USB');
        find('замена.txt');
        check($('transfers').textContent.includes('Изменение существующего файла'),'Перезапись по уведомлению тома');
        find('черновики');
        check($('transfers').textContent.includes('Только чтение на компьютере') && !/чтение с носителя/i.test($('transfers').textContent),
            'Уведомление на флешке не устанавливает автора записи');
        find('имя-до.txt');
        check(rows('files')===1 && $('files').textContent.includes('имя-после.txt'),'Поиск по прежнему имени');
        find('');
        check(rows('archives')===20 && $('archive-pages').querySelectorAll('button').length===2,'Пагинация действий');
        $('archive-pages').querySelectorAll('button')[1].click();
        check(rows('archives')===1,'Вторая страница действий');
        check($('transfers').textContent.includes('Содержимое совпало') && $('transfers').textContent.includes('Вероятный перенос'),'Разные основания');
        check([...$('transfers').querySelectorAll('details')].some(d=>d.textContent.includes('a'.repeat(64))),'Отображение SHA-256');
        const observed=[...$('transfers').tBodies[0].rows].find(row=>row.textContent.includes('наблюдение.txt'));
        check(observed && observed.cells[3].textContent.includes('Уведомление папки назначения · Создание файла') &&
            observed.cells[3].textContent.includes('b'.repeat(64)) &&
            observed.cells[4].textContent.includes('Только чтение с носителя'),'Путь по уведомлению и автор чтения');
        const possible=[...$('transfers').tBodies[0].rows].find(row=>row.textContent.includes('большой.bin'));
        check(possible && possible.cells[3].textContent.includes('Возможный перенос') &&
            possible.cells[3].textContent.includes('Появился одноимённый файл') && !possible.querySelector('details') &&
            possible.cells[4].textContent.includes('Автор записи неизвестен'),'Уведомление без хеша и автор чтения');
        check(!$('transfers').querySelector('img') && !$('archives').querySelector('img'),'Безопасный вывод путей и результатов');
        find('получено');check(rows('transfers')===1 && rows('sessions')===1 && rows('archives')===0,'Поиск по назначению');
        find('архивариус');check(rows('devices')===0 && rows('archives')===1,'Независимый поиск по архивам');
        find('');$('from').value='2031-01-01';filterReport();
        check(rows('devices')===0 && rows('archives')===0,'Ограничение по датам');
        $('reset').click();$('sessions').querySelectorAll('.rowbutton')[1].click();
        check(rows('transfers')===0 && !$('empty-transfers').hidden,'Старый сеанс без переносов');
        $('file-mode').value='all';filterReport(true);
        check(rows('files')===1 && $('files').textContent.includes('Только чтение'),'Обычное чтение сохранено');
        check($('alarm').hidden,'Новые типы записей распознаны');
    }
    document.documentElement.dataset.qa='passed';
}catch(err){ document.documentElement.dataset.qa='failed'; document.documentElement.dataset.reason=err.message; }
"""


def encoded(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.b64encode(data).decode("ascii")


def local_browser():
    for env, rel in (("PROGRAMFILES", "Google/Chrome/Application/chrome.exe"),
                     ("PROGRAMFILES(X86)", "Microsoft/Edge/Application/msedge.exe")):
        browser = Path(os.environ.get(env, "")) / rel
        if browser.is_file():
            return str(browser)
    for name in ("chromium", "google-chrome", "msedge"):
        if shutil.which(name):
            return shutil.which(name)
    raise RuntimeError("Для проверки требуется установленный Chrome, Edge или Chromium.")


def render(browser, folder, events, scope):
    template = (ROOT / "src/viewer.html").read_text("utf-8")
    records = (events if isinstance(events, bytes)
               else "\n".join(json.dumps(event, ensure_ascii=False) for event in events))
    meta = {"time": "2026-11-26T01:00:00Z", "scope": scope, "demo": True, "problems": []}
    blocks = (f'<script type="application/octet-stream" class="log-source" data-name="{encoded("тест")}">{encoded(records)}</script>'
              f'<script type="application/octet-stream" id="report-meta">{encoded(json.dumps(meta))}</script>')
    if scope == "archive":
        template = template.replace("<title>Журнал USB</title>", "<title>Архив</title>")
    if scope == "history":
        template = template.replace("<title>Журнал USB</title>", "<title>История</title>")
    file = folder / (scope + ".html")
    # Edge 80-85 starts this script but has no Element.replaceChildren API.
    legacy_dom = "<script>Element.prototype.replaceChildren=undefined;</script>"
    file.write_text(template.replace("<!-- USB-AUDIT-DATA -->", blocks + legacy_dom)
                    .replace("</body>", "<script>" + BROWSER_JS + "</script></body>"), encoding="utf-8")
    flags = [browser, "--headless=new", "--disable-background-networking", "--disable-extensions",
             "--no-first-run", "--no-default-browser-check", "--dump-dom",
             "--user-data-dir=" + str(folder / ("profile-" + scope)), file.as_uri()]
    result = subprocess.run(flags, capture_output=True, timeout=60)
    dom = result.stdout.decode("utf-8")
    if result.returncode or 'data-qa="passed"' not in dom.split("<head>", 1)[0]:
        raise AssertionError(dom.split("<head>", 1)[0] + result.stderr.decode("utf-8", "replace")[-400:])


def main():
    legacy = {"type": "connect", "time": "2026-11-23T08:00:00Z", "session": "old", "deviceId": "USB-DEMO"}
    current = dict(legacy, session="new", time="2026-11-24T08:00:00Z",
                   volumes=[dict(letter="E:", paths=[r"\Device\HarddiskVolume55"])])
    read = dict(legacy, type="file", action="Только чтение", accessMask="0x1", path=r"E:\old.txt")
    transfer = dict(current, type="transfer", evidence="matchingContent", sha256="a" * 64,
                    path=r"E:\отчёт.txt", destination=r"C:\получено\<img>.txt", sourceRecordId=11,
                    destinationRecordId=12, logEpoch="sample")
    other = dict(transfer, evidence="pairedAccess", destination=r"C:\архив\текст.txt",
                 sourceRecordId=21, destinationRecordId=22, sha256=None)
    observed = dict(current, type="transfer", evidence="observedMatchingContent", sha256="b" * 64,
                    uid="observed-demo", path=r"E:\наблюдение.txt", destination=r"C:\папка\наблюдение.txt",
                    sourceRecordId=31, destinationChange="Created", process="explorer.exe", account="usb-reader")
    possible = dict(observed, uid="create-demo", evidence="observedCreation", sha256=None,
                    path=r"E:\большой.bin", destination=r"C:\папка\большой.bin", sourceRecordId=32,
                    sourceBytes=5000000, destinationBytes=5000000)
    archive = {"type": "archiveAudit", "time": "2026-11-24T09:10:00Z", "action": "Удаление",
               "result": "<img> Отказано", "path": r"C:\Audit\Archive\usb-demo.jsonl", "source": "Windows Security",
               "account": "Архивариус", "recordId": 50, "logEpoch": "sample"}
    archive_more = [dict(archive, account="Тест", recordId=i) for i in range(51, 71)]
    def notification(change, second, **fields):
        return dict(current, type="file", source="volumeWatcher", change=change,
                    path=r"E:\документ.txt", time=f"2026-11-24T08:01:{second:02}Z", **fields)
    file_changes = [
        notification("created", 0), notification("changed", 0),
        dict(current, type="file", accessMask="0x2", path=r"\Device\HarddiskVolume55\документ.txt",
             account="writer", process="writer.exe", logEpoch="sample", recordId=101, time="2026-11-24T08:01:00Z"),
        notification("deleted", 3), notification("created", 4, uid="recreated"),
        dict(notification("renamed", 10), path=r"E:\имя-после.txt", oldPath=r"E:\имя-до.txt"),
        dict(current, type="file", accessMask="0x2", path=r"E:\задачи\документ.txt", account="b", process="b.exe",
             logEpoch="sample", recordId=201, time="2026-11-24T08:01:10Z"),
        dict(notification("created", 14), path=r"\Device\HarddiskVolume55\реестр.txt"),
    ]
    inbound = dict(current, type="transfer", direction="toUsb", sourceRecordId=98, destinationRecordId=101,
                   logEpoch="sample", localPath=r"C:\Работа\Сметы\документ.txt", path=r"E:\документ.txt",
                   destination=r"E:\документ.txt", evidence="matchingContent", sha256="c"*64, time="2026-11-24T08:01:00Z")
    recreated = dict(current, type="transfer", direction="toUsb", destinationEventUid="recreated", sourceRecordId=111,
                     localPath=r"C:\Черновики\документ.txt", path=r"E:\документ.txt", destination=r"E:\документ.txt",
                     evidence="observedMatchingContent", destinationChange="Created", sha256="d"*64, time="2026-11-24T08:01:04Z")
    overwrite_notice = dict(notification("changed", 18), path=r"E:\замена.txt", uid="changed-demo")
    overwrite = dict(recreated, time=overwrite_notice["time"], destination=overwrite_notice["path"],
                     path=overwrite_notice["path"], localPath=r"D:\Проекты\замена.txt", sourceRecordId=115,
                     destinationEventUid=overwrite_notice["uid"], destinationChange="Changed")
    probable = dict(inbound, localPath=r"C:\План\документ.txt", destination=r"E:\задачи\документ.txt",
                    path=r"E:\задачи\документ.txt", sourceRecordId=199, destinationRecordId=201, evidence="pairedAccess",
                    sha256=None, time="2026-11-24T08:01:10Z")
    kernel = dict(current,type="transfer",direction="toUsb",localPath=r"C:\ETW-папка\реестр.txt",
                  path=r"E:\реестр.txt",destination=r"E:\реестр.txt",usbNtPath=r"\Device\HarddiskVolume55\реестр.txt",
                  time="2026-11-24T08:01:14Z",evidence="kernelMatchingContent",sha256="e"*64,processId=250)
    kernel_only = dict(kernel,localPath=r"C:\ETW-папка\отдельно.txt",path=r"E:\отдельно.txt",destination=r"E:\отдельно.txt",
                       usbNtPath=r"\Device\HarddiskVolume55\отдельно.txt",time="2026-11-24T08:01:15Z",evidence="pairedKernelAccess",
                       source="kernelReadSecurityWrite",destinationRecordId=240,logEpoch="sample",sha256=None)
    usb_write = dict(current, type="file", time=kernel_only["time"], path=kernel_only["usbNtPath"],
                     accessMask="0x2", logEpoch="sample", recordId=240, processId=250, process="writer.exe", account="writer")
    with tempfile.TemporaryDirectory(prefix="usb-audit-viewer-") as temp:
        browser, folder = local_browser(), Path(temp)
        render(browser, folder, [archive], "archive")
        older = dict(legacy, time="2026-11-23T12:00:00", serial="SERIAL-A")
        later = dict(older, session="later", time="2026-11-25T00:00:00")
        independent = dict(older, session="independent", serial="SERIAL-B")
        # Конец первого подключения мог попасть в архив, которого уже нет в отчёте.
        render(browser, folder, [dict(later, type="disconnect", time="2026-11-25T01:00:00"),
                                 older, independent, later], "reconnected")
        # Без суффикса Z браузер читает эти ISO-даты в локальной зоне фильтра.
        before, after = "2026-11-24T23:59:59.800", "2026-11-25T00:00:00.200"
        midnight = [dict(current, time=before)]
        for name in ("уведомление.txt", "аудит.txt", "точная-связь.txt", "по-времени.txt"):
            path = "E:\\" + name
            notice = dict(current, type="file", source="volumeWatcher", change="changed", path=path)
            midnight.append(dict(notice, uid=name, time=after))
            if name == "уведомление.txt":
                midnight.append(dict(notice, time=before))
            elif name == "аудит.txt":
                midnight.append(dict(current, type="file", accessMask="0x2", path=path, time=before))
            else:
                edge = dict(kernel, localPath="C:\\Источник\\"+name, path=path, destination=path, time=before)
                if name == "точная-связь.txt":
                    edge["destinationEventUid"] = name
                midnight.append(edge)
        render(browser, folder, midnight, "midnight")
        shell_copy = dict(current, type="transfer", direction="toUsb", source="shellFileOperation",
                          evidence="shellDestinationObserved", operation="copy", shellEventId=18905, processId=321,
                          localPath=r"C:\Папка\ноль.txt", path=r"H:\ноль.txt", destination=r"H:\ноль.txt",
                          sourcePath=r"C:\Папка\ноль.txt", destinationEventUid="usb-write")
        shell_move = dict(shell_copy, direction="fromUsb", operation="move", sourcePath=r"H:\ноль.txt",
                          destination=r"D:\Приём\ноль.txt", localPath=r"D:\Приём\ноль.txt", destinationChange="ChangeTime")
        del shell_move["destinationEventUid"]
        command = dict(shell_move,type="shellCommand",evidence="shellOutcomeUnknown",sourcePath=r"H:\частный.txt",
                       path=r"H:\частный.txt",destination=r"C:\Private\частный.txt",localPath=r"C:\Private\частный.txt",
                       uid="unknown-command")
        command.pop("destinationChange")
        older_command = dict(command, session="orphan", uid="orphan-command", time="2026-11-23T08:10:00Z",
                             destination=r"C:\прежняя-папка\частный.txt",localPath=r"C:\прежняя-папка\частный.txt")
        # Закрытый архив с началом сеанса удалён. Файловые записи сохранили сеанс и устройство.
        render(browser, folder, [dict(notification("changed", 0), path=r"H:\ноль.txt", uid="usb-write"),
                                 shell_copy, shell_move,command,dict(command),older_command], "shell")
        prior = dict(current, session="prior")
        write = dict(prior, type="file", accessMask="0x2", path=r"E:\перезапись.txt")
        empty = [dict(current, session=f"empty-{i}", time=f"2026-11-25T08:{i:02}:00Z") for i in range(17)]
        unrelated = dict(current, deviceId="OTHER", session="other", time="2026-11-25T08:14:30Z")
        render(browser, folder, [prior, write, dict(prior, type="disconnect", time="2026-11-24T09:00:00Z"),
                                 unrelated, dict(unrelated, type="file", path=r"G:\чужой.txt", accessMask="0x2"),
                                 dict(unrelated, type="disconnect", time="2026-11-25T08:15:00Z"), *empty], "history")
        denied = dict(type="deviceDenied", time="2026-11-24T08:01:00Z", standalone=True,
                      deviceId="DENIED-ID", serial="S-42", session="attempt", basis="Security 6423", evidenceKey="Security/1")
        attached = dict(current, deviceId="DENIED-ATTACHED")
        render(browser, folder, [denied, dict(denied), dict(denied, deviceId="PARTIAL-ARCHIVE", standalone=False, session="partial", evidenceKey="archive/3"), attached, dict(denied, **{"session": attached["session"],
               "deviceId": attached["deviceId"], "standalone": False, "evidenceKey": "Security/2"}),
               dict(attached, type="disconnect", time="2026-11-24T09:00:00Z")], "denials")
        render(browser, folder, [legacy, read, current, transfer, other, dict(transfer), observed, dict(observed), possible,
                                 archive, dict(archive), *archive_more, *file_changes, inbound, dict(inbound), recreated, probable,
                                 kernel, kernel_only, usb_write, overwrite_notice, overwrite], "all")
        def row(data):
            return json.dumps(data, ensure_ascii=False).encode("utf-8") + b"\n"

        before = row(dict(current, type="file", path=r"E:\до-�.txt", accessMask="0x2"))
        torn = b'{"type":"status","message":"\xd0\n'
        after = row(dict(current, type="file", path=r"E:\после-😀.txt", accessMask="0x2"))
        boundary = after.index("😀".encode("utf-8"))
        prefix = row(current) + before + torn
        padding = b" " * (196608 - 2 - boundary - len(prefix))
        render(browser, folder, prefix + padding + after, "damaged")

        recovered = dict(current, deviceId="RECOVERED-ACCESS", session="recovered-access")
        failed = dict(denied, deviceId=recovered["deviceId"], session=recovered["session"], standalone=False)
        successful = dict(recovered, type="file", path=r"E:\read.txt", accessMask="0x1", time="2026-11-24T08:02:00Z")
        newer = dict(current, deviceId="NEWER-DENIAL", session="newer-denial")
        render(browser, folder, [recovered, failed, successful, newer,
                                 dict(successful, deviceId=newer["deviceId"], session=newer["session"]),
                                 dict(failed, deviceId=newer["deviceId"], session=newer["session"],
                                      time="2026-11-24T08:03:00Z", evidenceKey="test/newer"),
                                 dict(newer, type="file", time="2026-11-24T08:04:00Z",
                                      source="volumeWatcher", change="created", path=r"E:\notice.txt")],
               "recovered-access")
    print("Пройдены проверки отчёта для двух версий записей, фильтров, пагинации и отдельного архива.")


if __name__ == "__main__":
    main()
