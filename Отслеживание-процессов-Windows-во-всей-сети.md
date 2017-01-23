# Отслеживание процессов Windows во всей сети
Что мы хотим получить? Мы хотим отслеживать какие программы (процессы) запускаются на windows-компьтерах нашего предприятия. На всех компьютерах, серверах и рабочих станциях. Мы хотим обнаруживать запуск неизвестных или опасных, на наш взгляд, процессов.  
Как мы этого добьемся? Мы будем использовать стек [ELK](https://www.elastic.co/) для сбора логов аудита всех машин с помощью агента [winlogbeat](https://www.elastic.co/guide/en/beats/winlogbeat/current/index.html). Мы включим аудит событий Windows таким образом, чтобы получить регистрацию событий запуска процессов в системе. Мы создадим в elasticsearch очень простой индекс win-proc-list, в котором будет храниться "профиль" нашей системы - категоризированный список известных нам процессов. Этот индекс мы будем обновлять вручную, с помощью двух простых скриптов на python: get_proc_list и set_proc_list. Мы сделаем dashboard на Kibana, где будет отображаться необходимая нам информация и можно будет фильтровать данные о запущенных процессах по категориям, хостам, на которых они запускались, и просматривать сырые логи с информацией о событиях запуска процессов.  
Приступим ...  
## Установка и настройка [ELK](https://www.elastic.co/)
Об этом смотреть в [документации на ELK](https://www.elastic.co/guide/index.html). Дополнительно о конфигурации ELK для маленьких (200-300 хостов) компаний можно почитать в моей статье ["Elastic для маленьких. Оптимизируем для небольшой компании"](https://esguardian.ru/2016/12/25/elastic-for-little-ones-optimize-for-a-small-company/).  

Теперь надо раскатать на все хосты в нашей сети [winlogbeat](https://www.elastic.co/guide/en/beats/winlogbeat/current/index.html). Один из способов - использовать MS System Center Configuration Manager. Этот способ описан в моей статье [Логи Windows на ELK](https://esguardian.ru/2016/12/18/windows-logs-to-elk/), кстати этот способ может быть использован и для ручной установки.  
## Настройка аудита событий в Windows
Общие сведения об аудите безопасности смотрите [здесь](https://technet.microsoft.com/ru-ru/library/mt431897(v=vs.85).aspx). Мы будем использовать расширенные политики аудита безопасности. Как минимум нам надо включить Аудит создания процессов. Я рекомендую использовать такой шаблон политик (извините, что не по-русски, это я писал для администратора англоязычного контроллера домена):

        Обязательная конфигурация аудита.
    Устанавливать для всех серверов и рабочих станций групповой политикой, не перекрывать эту политику.
    Для недоменных станций и серверов настроить в локальной политике безопасности (gpedit.msc) 
    
        Включение расширенной политики аудита
    
    Computer Configuration -> Policies -> Windows Settings.
    
    Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings
    выставить Enable
    
        Необходимые настройки
    
    Account Logon - Audit Other Account Logon Events
    Account Management - Все политики
    Detailed Tracking - Audit Process Creation
    Detailed Tracking - Audit Process Termination
    Logon/Logoff - Audit Account Lockout
    Logon/Logoff - Audit Logoff
    Logon/Logoff - Audit Logon
    Logon/Logoff - Audit Other Logon/Logoff Events
    Logon/Logoff - Audit Special Logon
    Policy Change - Audit Audit Policy Change
    Policy Change - Audit Authentication Policy Change
    Policy Change - Audit Authorization Policy Change
    Policy Change - Audit Other Policy Change Events
    System - Audit Security State Change
    System - Audit Security System Extension
    System - Audit System Integrity
    
    Для перечисленных политик должен быть включен аудит успех/отказ. 
    Для остальных политик в группе должно быть установлено состояние "ненастроено".

## Подготовка реестра процессов в нашей сети
Нам понадобится вспомогательный индекс `win-proc-list`. Сначала мы создадим его шаблон и запишем в elastic. Готовый шаблон можно взять [здесь](https://github.com/ESGuardian/esg-logger/blob/master/ELK/etc/logstash/win-proc-list-template.json). Я обычно складываю шаблоны в `/etc/logstash`. Теперь нам нужно отправить шаблон в elastic командой с консоли:

    curl -XPUT 'http://localhost:9200/_template/win-proc-list' -d@/etc/logstash/win-proc-list-template.json

Еще одна проблема. В стандартном индексе `winlogbeat` есть поле `event_data.NewProcessName`, но в него пишется полный путь к файлу с программой. Это не очень здорово для анализа, поскольку один и тот же по сути модуль может запускаться из разных путей (например из профиля пользователя). Нам нужно добавить поле `event_data.NewProcessBareName`, которое будет содержать "голое" имя файла. И еще надо добавить парочку полей: `event_data.NewProcessSeverity` и `event_data.NewProcessSeverityComment`. Последнее поле разумно сделать `analyzed`. В стандартном шаблоне для `winlogbeat` новые поля объявляются `not_analyzed`. Значит нужно внести правку в шаблон для этого поля. Это нужно сделать до перезапуска `logstash`.  Правленный шаблон для elastic версии 2.х можно взять [здесь](https://github.com/ESGuardian/esg-logger/blob/master/ELK/etc/logstash/winlogbeat.template-es2x.json) или [для версии 5.х](https://github.com/ESGuardian/esg-logger/blob/master/ELK/etc/logstash/winlogbeat.template.json). Или вставьте в свой шаблон в нужное место фрагмент для версии 2.х:

        "event_data": {
          "properties": {
            "NewProcessSeverityComment": {
              "ignore_above": 1024,
              "index": "analyzed",
              "type": "string"
            }
          }
        },

или для версии 5.х

        "event_data": {
          "properties": {
            "NewProcessSeverityComment": {
              "norms": false,
              "type": "text"
            }
          }
        },

Я держу шаблоны в каталоге `/etc/logstash` и во всех файлах конфигурации `logstash` написано перезагружать шаблон в `elastic` при запуске `logstash`.   
Еще нам понадобится [elasticsearch filter plugin for logstash](https://www.elastic.co/guide/en/logstash/current/plugins-filters-elasticsearch.html), по указанной ссылке вы прочитаете, как его добавить.

Теперь нам нужно добавить необходимые поля к индексу `winlogbeat-*`. Мы это сделаем в фильтре Logstash. Можно взять мой готовый [файл конфигурации для logstash](https://github.com/ESGuardian/esg-logger/blob/master/ELK/etc/logstash/conf.d/03-beats.conf). Но пока его лучше не включать в полном объеме. Пока у нас нет индекса с профилем процессов, нет надобности записывать в elastic "мусорные" значения полей. Пока нам нужен только этот фрагмент в секции `filter`:

    if [beat][hostname] {
        ruby {code => "event['beat']['hostname'] = event['beat']['hostname'].downcase;"}
    }
    if [type] == "wineventlog" {
        if [event_data][LogonType] {
            ruby { 
                code => "dict = {'0'=>'Системный', '1'=>'Неизвестный', '2'=>'Интерактивный', '3'=>'Сетевой', '4'=>'Пакетный', '5'=>'Как Сервис', '6'=>'Прокси', '7'=>'Снятие блокировки (локально)', '8'=>'Сетевой (открытый текст)', '9'=>'Новая учетная запись', '10'=>'Интерактивный (удаленно)', '11'=>'Интерактивный (из кэша)', '12'=>'Интерактивный (удаленно, из кэша)', '13'=>'Снятие блокировки (из кэша)'}; key = event['event_data']['LogonType']; event['event_data']['LogonType'] = dict[key];"
            }        
        }
        if [event_data][NewProcessName] {
            mutate {
                add_field => {
                    "[event_data][NewProcessBareName]" => "NewProcessBareName"
                }
            }
            ruby {
                code => "event['event_data']['NewProcessBareName'] = event['event_data']['NewProcessName'].split('\\')[-1];"            
            }                    
        }
    }

Пора перезапустить `logstash`.  
Прекрасно. Стоит подождать недельку, пока elastic наберет серьезную базу событий аудита. После чего можно будет создать начальный профиль - список "обычных" процессов в нашей системе. Для этого мы будем использовать два консольных скрипта [get_proc_list.py](https://github.com/ESGuardian/esg-logger/blob/master/ELK/usr/local/bin/get_proc_list.py) и [set_proc_list.py](https://github.com/ESGuardian/esg-logger/blob/master/ELK/usr/local/bin/set_proc_list.py). Первый скрипт пройдется по записям аудита и создаст файл с уникальными именами процессов вида: proc_name:Неизвестный:Авто. Этот файл можно открыть в текстовом редакторе и заменить `Неизвестный` на `Обычный`. Делайте это с некоторой осторожностью. Вдруг у вас там вирус затесался. Пометить его обычным процессом - плохая идея. После редактирования и сохранения файла, запускаем `set_proc_list.py`. Всё. Первый профиль записан.  
## Пополнение логов раскраской процессов
Сначала не забудем, что мы должны установить плагин elasticsearch для logstash. Если мы еще этого не делали, то идем в домашний каталог `logstash`, не забываем, что они разные для разных версий. У меня `logstash 2.4`. Её домашний каталог: `/opt/logstash`. У версий 5.x - `/usr/share/logstash`. Из домашнего каталога запускаем команду:

    bin/logstash-plugin install logstash-filter-elasticsearch
   
Теперь можно установить окончательный файл конфигурации `logstash`, либо взяв мой, указанный в ссылке выше, либо поменяв в своем секцию `filter` вот так:  

    if [beat][hostname] {
        ruby {code => "event['beat']['hostname'] = event['beat']['hostname'].downcase;"}
    }
    if [type] == "wineventlog" {
        if [event_data][LogonType] {
            ruby { 
                code => "dict = {'0'=>'Системный', '1'=>'Неизвестный', '2'=>'Интерактивный', '3'=>'Сетевой', '4'=>'Пакетный', '5'=>'Как Сервис', '6'=>'Прокси', '7'=>'Снятие блокировки (локально)', '8'=>'Сетевой (открытый текст)', '9'=>'Новая учетная запись', '10'=>'Интерактивный (удаленно)', '11'=>'Интерактивный (из кэша)', '12'=>'Интерактивный (удаленно, из кэша)', '13'=>'Снятие блокировки (из кэша)'}; key = event['event_data']['LogonType']; event['event_data']['LogonType'] = dict[key];"
            }        
        }
        if [event_data][NewProcessName] {
            mutate {
                add_field => {
                    "[event_data][NewProcessBareName]" => "NewProcessBareName"
                    "[event_data][NewProcessSeverity]" => "Неизвестный"
                    "[event_data][NewProcessSeverityComment]" => "Авто"
                }
            }
            ruby {
                code => "event['event_data']['NewProcessBareName'] = event['event_data']['NewProcessName'].split('\\')[-1];"            
            }
            elasticsearch {
                add_tag => ["%{[event_data][NewProcessBareName]}"]
                index => "win-proc-list"
                query => "proc_name:%{[event_data][NewProcessBareName]}"
                
                fields => [["severity","[event_data][NewProcessSeverity]"], ["comment","[event_data][NewProcessSeverityComment]"]]
            }
        
        }
    }

Перезапускаем `logstash`. Раскраска логов началась.   
Периодически мы можем обновлять наш каталог процессов с помощью скриптов `get_proc_list` и `set_proc_list`.
## Теперь в Кибану
Конечно, каждый сам под себя делает дашборды, но в качестве заготовки можно использовать мои элементы, которые лежат [здесь](https://github.com/ESGuardian/esg-logger/tree/master/ELK/dashboard-elements/WinLog).  
## И кое что о "клонах"
Есть еще такая проблема, как "подмена правильной программы", то есть запуск из другого расположения программы с таким же названием файла. Это может быть нормально, например, когда нужны разные версии, а может быть не нормально. В моем дашборде есть табличная визуализация `winlog_процессы_полные_пути_по_хостам`. Последняя колонка называется `Клоны` и показывает количество разных путей запуска одноименной программы на одном хосте. Можно отсортировать таблицу по убыванию значения в этой колонке (там стрелочку сортировки нажать надо, если вы забыли) и увидеть всех клонов во всей красе.  

Вот и всё, пожалуй. Только не думайте, что это некое средство обнаружения вирусов. Нет. Вирусы в такой фигне вполне могут замаскироваться. Это довольно удобная штука для контроля приложений и поиска нежелательных, например, дурацких игрушек, всяких рекламных программок, очередных лучших в Мире интернет браузеров и прочего мусора которым ваши коллеги забивают свои компьютеры и требуют срочно купить новый, поскольку на этом память кончилась.
