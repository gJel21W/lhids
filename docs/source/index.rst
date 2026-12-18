.. L-HIDS documentation master file, created by
   sphinx-quickstart on Fri Dec 18 03:38:41 2026.
   You can adapt this file completely to your liking, but it should at least
   contain the root `toctree` directive.

L-HIDS documentation
====================

Легковесная система обнаружения вторжений 
на уровне хоста (Host-based Intrusion Detection System) 
для веб-серверов: мониторинг целостности файлов 
по алгоритму SHA-256, обнаружение атак 
на основе регулярных выражений в логах Nginx/Apache и 
оповещения в Telegram. Python, интерфейс командной строки + systemd.

.. toctree::
   :maxdepth: 2
   :caption: Содержание

   modules
   main

Запуск
------

.. code-block:: bash

   python main.py --config config.json
   python main.py --config config.json --build-baseline
   python main.py --config config.json --once

* :ref:`genindex`
* :ref:`modindex`