#!/usr/bin/env python3

import os
import sys
import shlex
import subprocess
import json
import shutil
import socket
import tempfile
import urllib.request
import time
import base64
import math
from html import escape as esc
try:
    from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                                 QHBoxLayout, QLabel, QPushButton, QComboBox,
                                 QLineEdit, QCheckBox, QStackedWidget, QMessageBox,
                                 QTextEdit, QListWidget, QListWidgetItem, QFrame,
                                 QGraphicsDropShadowEffect, QGraphicsOpacityEffect, QProgressBar,
                                 QListView, QGridLayout, QScrollArea, QRadioButton, QButtonGroup, QSpinBox)
    from PyQt6.QtGui import QIcon, QPixmap, QColor, QPainter, QPen, QFont, QFontDatabase
    from PyQt6.QtCore import (Qt, QThread, pyqtSignal, QEvent, QTimer, QByteArray, QRectF, QSize, QPoint,
                              QPropertyAnimation, QEasingCurve)
    from PyQt6.QtSvg import QSvgRenderer
except ImportError:
    from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                                 QHBoxLayout, QLabel, QPushButton, QComboBox,
                                 QLineEdit, QCheckBox, QStackedWidget, QMessageBox,
                                 QTextEdit, QListWidget, QListWidgetItem, QFrame,
                                 QGraphicsDropShadowEffect, QGraphicsOpacityEffect, QProgressBar,
                                 QListView, QGridLayout, QScrollArea, QRadioButton, QButtonGroup, QSpinBox)
    from PySide6.QtGui import QIcon, QPixmap, QColor, QPainter, QPen, QFont, QFontDatabase
    from PySide6.QtCore import (Qt, QThread, Signal as pyqtSignal, QEvent, QTimer, QByteArray, QRectF, QSize, QPoint,
                                QPropertyAnimation, QEasingCurve)
    from PySide6.QtSvg import QSvgRenderer

class _ComboFixer:
    def fix(self, combo):
        combo.view().window().setWindowFlags(
            Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint
        )

SIMULATE = "--simulate" in sys.argv

FILES = [
    "/usr/bin/weld",
    "/etc/weld/sources.list",
    "/etc/motd",
    "/etc/weld/trusted_keys/arvorlinux-keyring.pub"
]

STYLES = """
QMainWindow{background:#f5f7fb;}
QWidget{font-size:14px;color:#243042;}

QLabel{color:#243042;}
QLabel[heading="true"]{font-size:28px;font-weight:700;color:#172033;}
QLabel[subheading="true"]{font-size:15px;color:#66758d;}

QPushButton{background:#fff;border:1px solid #d9e1eb;border-radius:12px;padding:11px 24px;color:#314056;font-weight:600;}
QPushButton:hover{background:#f8faff;border-color:#4a78ff;}
QPushButton:disabled{background:#f1f4f9;color:#a3afc2;border-color:#e5ebf3;}
QPushButton[primary="true"]{background:#4a78ff;color:#fff;border:none;}
QPushButton[primary="true"]:hover{background:#3868ef;}
QPushButton[primary="true"]:pressed{background:#2d58d6;}
QPushButton[ghost="true"]{background:transparent;border:none;color:#66758d;padding:11px 14px;}
QPushButton[ghost="true"]:hover{background:#fff1f1;color:#b02b2b;}
QFrame#navbar{background:transparent;border:none;border-top:1px solid #e3e9f2;}

QLineEdit,QComboBox{background:#fff;border:1px solid #d9e1eb;border-radius:12px;padding:0 14px;min-height:42px;max-height:44px;color:#243042;selection-background-color:#4a78ff;font-size:14px;}
QLineEdit:focus,QComboBox:focus{border:1.5px solid #4a78ff;background:#fbfcff;}
QComboBox::drop-down{subcontrol-origin:padding;subcontrol-position:center right;width:32px;border:none;}
QComboBox::down-arrow{image:url("data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxMiIgaGVpZ2h0PSIxMiIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IiM2NDc0OGIiIHN0cm9rZS13aWR0aD0iMi41IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPjxwYXRoIGQ9Ik02IDlsNiA2IDYtNiIvPjwvc3ZnPg==");width:12px;height:12px;margin-right:10px;}
QComboBox QAbstractItemView{background-color:#ffffff;border:1px solid #d9e1eb;border-radius:10px;padding:6px;color:#243042;selection-background-color:#4a78ff;selection-color:#ffffff;outline:none;}
QComboBox QAbstractItemView::item{min-height:36px;padding:6px 12px;border-radius:6px;color:#243042;}
QComboBox QAbstractItemView::item:hover{background-color:#f0f5ff;color:#4a78ff;}
QComboBox QAbstractItemView::item:selected{background-color:#4a78ff;color:#ffffff;}
QComboBoxPrivateContainer{background:#ffffff;border:1px solid #d9e1eb;border-radius:10px;padding:0;}
QComboBoxPrivateScroller{background:#ffffff;}

QFrame[card="true"]{background:#fff;border:1px solid #e5ebf3;border-radius:18px;}

QFrame[alert="warning"]{background:#fff8ea;border:1px solid #f1d184;border-radius:10px;}
QLabel[alert-text="warning"]{color:#8c5a0b;}
QFrame[alert="danger"]{background:#fff1f1;border:1px solid #f3b7b7;border-radius:10px;}
QLabel[alert-text="danger"]{color:#b02b2b;}

QTextEdit[log="true"]{background:#0f1726;color:#7ee0a3;border:none;border-radius:12px;padding:14px;font-size:12px;}

QProgressBar{background:#e4eaf2;border:none;border-radius:6px;height:12px;text-align:center;}
QProgressBar::chunk{border-radius:6px;background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #4a78ff,stop:1 #7aa2ff);}

QMessageBox{background-color:#ffffff;border:1px solid #d9e1eb;border-radius:16px;}
QMessageBox QLabel{color:#1e293b;font-size:14px;font-weight:500;}
QMessageBox QPushButton{background:#4a78ff;color:#ffffff;border:none;border-radius:10px;padding:8px 22px;font-size:13px;font-weight:600;min-width:70px;}
QMessageBox QPushButton:hover{background:#3868ef;}

QScrollArea{border:none;background:transparent;}

QScrollBar:vertical{background:transparent;width:6px;margin:0;}
QScrollBar::handle:vertical{background:#cbd5e1;min-height:25px;border-radius:3px;}
QScrollBar::handle:vertical:hover{background:#94a3b8;}
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical,QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical{background:none;border:none;height:0;}

QCheckBox{font-size:13px;color:#334155;spacing:10px;padding:4px 0;}
QCheckBox::indicator{width:18px;height:18px;border-radius:5px;border:1.5px solid #cbd5e1;background-color:#ffffff;}
QCheckBox::indicator:hover{border-color:#4a78ff;background-color:#f8faff;}
QCheckBox::indicator:checked{border-color:#4a78ff;background-color:#4a78ff;image:url("data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxMiIgaGVpZ2h0PSIxMiIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9IndoaXRlIiBzdHJva2Utd2lkdGg9IjQiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+PHBvbHlsaW5lIHBvaW50cz0iMjAgNiA5IDE3IDQgMTIiLz48L3N2Zz4="); }
"""

ARVOR_LOGO_SVG = """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape"
     width="4096" height="4096" viewBox="0 0 4096 4096">
  <title>Arvor Linux logo (vector)</title>
  <defs><radialGradient id="grad" gradientUnits="userSpaceOnUse" cx="3005.3" cy="3052.8" r="2906.1"><stop offset="0" stop-color="rgb(128,255,0)"/><stop offset="0.541" stop-color="rgb(72,145,0)"/><stop offset="1" stop-color="rgb(24,48,0)"/></radialGradient></defs>
  <g inkscape:groupmode="layer" inkscape:label="circulo" id="circulo">
    <circle cx="2062.0" cy="2109.5" r="1572.1" fill="url(#grad)"/>
  </g>
  <g inkscape:groupmode="layer" inkscape:label="glifos-brancos" id="glifos-brancos">
    <g transform="scale(4)">
      <path d="M218.65 684.32 C218.29 683.96 218.00 679.02 218.00 673.33 L218.00 663.00 208.50 662.88 C203.28 662.81 198.44 662.69 197.75 662.62 C196.78 662.53 196.44 652.86 196.24 618.75 L195.98 575.00 206.99 575.00 L218.00 575.00 218.00 564.00 L218.00 553.00 240.00 553.00 L262.00 553.00 262.00 542.00 L262.00 531.00 294.75 531.00 L327.50 531.00 327.50 520.25 C327.50 512.38 327.84 509.47 328.75 509.38 C329.44 509.31 339.23 509.19 350.50 509.12 L371.00 509.00 371.00 465.50 L371.00 422.00 360.00 422.00 L349.00 422.00 349.00 411.00 L349.00 400.00 316.25 400.00 L283.50 400.00 283.50 410.75 L283.50 421.50 272.50 421.78 L261.50 422.06 261.67 432.78 L261.85 443.50 272.88 444.00 L283.92 444.50 283.92 465.50 L283.92 486.50 272.87 487.00 L261.83 487.50 261.84 498.25 L261.86 509.00 250.96 509.00 L240.07 509.00 239.78 498.25 L239.50 487.50 228.75 487.22 L218.00 486.93 218.00 476.47 L218.00 466.00 208.50 465.88 C203.28 465.81 198.44 465.69 197.75 465.62 C196.85 465.54 196.42 462.45 196.22 454.75 L195.93 444.00 206.97 444.00 L218.00 444.00 218.00 422.00 L218.00 400.00 240.00 400.00 L262.00 400.00 262.00 389.00 L262.00 378.00 338.50 378.00 L415.00 378.00 415.00 389.00 L415.00 400.00 426.00 400.00 L437.00 400.00 437.00 411.00 L437.00 422.00 448.00 422.00 L459.00 422.00 459.00 531.50 L459.00 641.00 480.94 641.00 L502.89 641.00 502.69 651.75 C502.55 659.50 502.15 662.53 501.25 662.62 C500.56 662.69 495.61 662.81 490.25 662.88 L480.50 663.00 480.50 673.75 L480.50 684.50 437.00 684.50 L393.50 684.50 393.22 673.75 L392.93 663.00 359.97 663.00 L327.00 663.00 327.00 673.98 L327.00 684.96 273.15 684.96 C243.53 684.96 219.01 684.67 218.65 684.32 Z M509.00 665.00 C509.00 663.30 509.67 663.00 513.50 663.00 C517.40 663.00 518.00 662.72 518.00 660.91 C518.00 659.65 518.80 658.60 520.00 658.29 C521.92 657.79 522.00 656.93 522.00 637.88 C522.00 618.67 521.93 618.00 520.00 618.00 C518.53 618.00 518.00 617.33 518.00 615.50 C518.00 613.52 517.49 613.00 515.59 613.00 C513.86 613.00 513.25 612.50 513.43 611.25 C513.61 609.97 514.78 609.42 517.78 609.20 C521.12 608.95 521.93 608.49 522.19 606.70 C522.48 604.64 523.07 604.49 531.25 604.32 L540.00 604.14 540.00 633.57 L540.00 663.00 544.50 663.00 C548.33 663.00 549.00 663.30 549.00 665.00 C549.00 666.93 548.33 667.00 529.00 667.00 C509.67 667.00 509.00 666.93 509.00 665.00 Z M554.00 665.07 C554.00 663.83 554.80 663.02 556.25 662.82 C557.73 662.61 558.50 661.81 558.50 660.50 C558.50 659.40 559.06 658.44 559.75 658.38 C560.44 658.31 561.45 658.19 562.00 658.12 C562.63 658.05 563.00 650.61 563.00 638.07 C563.00 618.16 563.00 618.14 560.75 617.82 C559.27 617.61 558.50 616.81 558.50 615.50 C558.50 614.19 557.73 613.39 556.25 613.18 C554.80 612.98 554.00 612.17 554.00 610.93 C554.00 609.31 554.72 609.00 558.43 609.00 C562.26 609.00 562.90 608.70 563.18 606.75 C563.48 604.62 563.95 604.50 572.00 604.50 L580.50 604.50 580.81 608.75 C581.09 612.72 580.95 613.00 578.56 613.00 C576.50 613.00 576.00 613.49 576.00 615.50 C576.00 618.94 580.70 619.16 581.18 615.75 C581.36 614.51 582.02 613.50 582.67 613.50 C584.16 613.50 585.50 612.16 585.50 610.67 C585.50 610.03 586.48 609.36 587.69 609.19 C589.05 608.99 589.99 608.05 590.19 606.69 C590.48 604.61 591.02 604.49 601.25 604.31 L612.00 604.11 612.00 606.56 C612.00 608.50 612.52 609.00 614.50 609.00 C616.33 609.00 617.00 609.53 617.00 611.00 C617.00 612.79 618.04 613.47 620.25 613.12 C620.66 613.05 621.00 624.25 621.00 638.00 L621.00 663.00 625.50 663.00 C629.33 663.00 630.00 663.30 630.00 665.00 C630.00 666.93 629.33 667.00 612.09 667.00 C595.60 667.00 594.20 666.86 594.43 665.25 C594.57 664.29 595.63 663.36 596.78 663.19 C598.05 663.00 599.00 662.01 599.19 660.69 C599.37 659.40 600.32 658.38 601.50 658.21 C603.43 657.94 603.49 657.28 603.21 637.96 C602.93 618.90 602.83 618.00 600.96 618.00 C599.54 618.00 599.00 617.32 599.00 615.50 C599.00 613.07 598.80 613.00 592.00 613.00 C585.20 613.00 585.00 613.07 585.00 615.50 C585.00 617.33 584.47 618.00 583.00 618.00 C581.06 618.00 581.00 618.67 581.00 640.50 C581.00 662.33 581.06 663.00 583.00 663.00 C584.33 663.00 585.00 663.67 585.00 665.00 C585.00 666.91 584.33 667.00 569.50 667.00 C554.85 667.00 554.00 666.89 554.00 665.07 Z M648.36 665.25 C648.45 664.14 647.67 663.38 646.25 663.18 L644.00 662.86 644.00 640.50 L644.00 618.14 641.75 617.82 C640.27 617.61 639.50 616.81 639.50 615.50 C639.50 614.19 638.73 613.39 637.25 613.18 C635.80 612.98 635.00 612.17 635.00 610.93 C635.00 609.31 635.72 609.00 639.43 609.00 C643.26 609.00 643.90 608.70 644.18 606.75 C644.48 604.62 644.95 604.50 653.00 604.50 L661.50 604.50 661.77 631.25 L662.03 658.00 668.91 658.00 C674.84 658.00 675.76 657.76 675.64 656.25 C675.52 654.77 676.54 654.45 682.25 654.20 C688.67 653.92 689.00 653.79 689.00 651.45 C689.00 649.50 688.49 649.00 686.50 649.00 C685.13 649.00 684.05 648.66 684.12 648.25 C684.18 647.84 684.18 640.86 684.12 632.75 C684.01 618.71 683.90 618.00 682.00 618.00 C680.53 618.00 680.00 617.33 680.00 615.50 C680.00 613.52 679.49 613.00 677.59 613.00 C675.86 613.00 675.25 612.50 675.43 611.25 C675.61 609.98 676.89 609.36 680.09 609.00 C683.67 608.59 684.50 608.12 684.50 606.50 C684.50 604.67 685.23 604.48 693.25 604.32 L702.00 604.14 702.00 631.00 L702.00 657.86 704.25 658.18 C706.12 658.45 706.55 659.22 706.81 662.75 L707.11 667.00 695.68 667.00 L684.25 667.00 684.31 662.75 C684.37 659.12 684.06 658.45 682.19 658.18 C680.42 657.92 680.00 658.36 680.00 660.43 C680.00 662.50 679.52 663.00 677.50 663.00 C675.67 663.00 675.00 663.53 675.00 665.00 C675.00 666.90 674.33 667.00 661.61 667.00 C649.47 667.00 648.24 666.84 648.36 665.25 Z M711.43 665.25 C711.61 663.98 712.89 663.36 716.09 663.00 C719.67 662.59 720.50 662.12 720.50 660.50 C720.50 659.40 721.06 658.44 721.75 658.38 C722.44 658.31 723.45 658.19 724.00 658.12 C724.55 658.06 725.00 657.13 725.00 656.07 C725.00 654.83 725.80 654.02 727.25 653.82 C728.73 653.61 729.50 652.81 729.50 651.50 C729.50 650.40 730.06 649.44 730.75 649.38 C731.44 649.31 732.45 649.19 733.00 649.12 C733.55 649.06 734.00 648.13 734.00 647.07 C734.00 645.87 734.80 645.02 736.12 644.82 C738.04 644.53 738.25 643.86 738.25 638.00 C738.25 632.14 738.04 631.47 736.12 631.18 C734.83 630.99 734.00 630.13 734.00 629.00 C734.00 627.83 733.16 627.02 731.75 626.82 C730.27 626.61 729.50 625.81 729.50 624.50 C729.50 623.19 728.73 622.39 727.25 622.18 C725.84 621.98 725.00 621.17 725.00 620.00 C725.00 618.83 724.16 618.02 722.75 617.82 C720.46 617.49 720.35 617.24 720.12 612.06 C720.01 609.33 719.68 609.09 715.75 608.81 C712.27 608.56 711.50 608.14 711.50 606.50 C711.50 604.57 712.17 604.50 731.50 604.50 C751.48 604.50 751.50 604.50 751.82 606.75 C752.11 608.80 751.74 609.00 747.57 609.00 C743.67 609.00 743.00 609.29 743.00 611.00 C743.00 612.79 744.04 613.47 746.25 613.12 C746.66 613.05 747.00 616.15 747.00 620.00 C747.00 626.80 747.07 627.00 749.50 627.00 C751.50 627.00 752.00 626.50 752.00 624.50 C752.00 622.53 752.51 622.00 754.39 622.00 C756.05 622.00 756.74 621.47 756.64 620.25 C756.55 619.16 757.32 618.38 758.69 618.19 C760.03 618.00 761.00 617.05 761.19 615.73 C761.36 614.55 762.40 613.34 763.50 613.04 C767.32 612.01 765.79 609.53 761.00 609.00 C757.33 608.59 756.50 608.13 756.50 606.50 C756.50 604.61 757.23 604.49 769.75 604.30 L783.00 604.09 783.00 606.55 C783.00 608.79 782.61 609.00 778.50 609.00 C774.67 609.00 774.00 609.30 774.00 611.00 C774.00 612.33 773.33 613.00 772.00 613.00 C770.53 613.00 770.00 613.67 770.00 615.50 C770.00 617.50 769.50 618.00 767.50 618.00 C765.67 618.00 765.00 618.53 765.00 620.00 C765.00 621.31 764.33 622.00 763.07 622.00 C761.83 622.00 761.02 622.80 760.82 624.25 C760.61 625.70 759.70 626.61 758.25 626.82 C756.84 627.02 756.00 627.83 756.00 629.00 C756.00 630.17 756.84 630.98 758.25 631.18 C760.12 631.45 760.55 632.22 760.81 635.75 C761.08 639.57 761.82 640.50 764.25 640.12 C764.66 640.05 765.00 641.12 765.00 642.50 C765.00 644.50 765.50 645.00 767.50 645.00 C769.33 645.00 770.00 645.53 770.00 647.00 C770.00 648.79 771.04 649.47 773.25 649.12 C773.66 649.05 774.00 650.12 774.00 651.50 C774.00 653.50 774.50 654.00 776.50 654.00 C778.80 654.00 779.00 654.37 779.00 658.50 L779.00 663.00 783.50 663.00 C787.33 663.00 788.00 663.30 788.00 665.00 C788.00 666.93 787.33 667.00 767.59 667.00 C748.72 667.00 747.20 666.87 747.43 665.25 C747.61 663.98 748.89 663.36 752.09 663.00 C755.67 662.59 756.50 662.12 756.50 660.50 C756.50 659.19 755.73 658.39 754.25 658.18 C752.30 657.90 752.00 657.26 752.00 653.43 C752.00 649.40 751.78 649.00 749.56 649.00 C747.65 649.00 747.20 648.56 747.50 647.00 C747.80 645.44 747.35 645.00 745.44 645.00 C743.70 645.00 743.00 645.55 743.00 646.93 C743.00 648.17 742.20 648.98 740.75 649.18 C739.30 649.39 738.39 650.30 738.18 651.75 C737.98 653.20 737.17 654.00 735.93 654.00 C734.31 654.00 734.00 654.72 734.00 658.50 C734.00 662.33 734.30 663.00 736.00 663.00 C737.33 663.00 738.00 663.67 738.00 665.00 C738.00 666.90 737.33 667.00 724.59 667.00 C712.39 667.00 711.20 666.84 711.43 665.25 Z M349.00 630.00 L349.00 619.00 360.00 619.00 L371.00 619.00 371.00 630.00 L371.00 641.00 382.00 641.00 L393.00 641.00 393.00 630.00 L393.00 619.00 382.00 619.00 L371.00 619.00 371.00 575.00 L371.00 531.00 360.00 531.00 L349.00 531.00 349.00 541.99 L349.00 552.97 316.48 553.24 L283.96 553.50 283.97 596.75 C283.97 620.54 283.98 640.23 283.99 640.50 C284.00 640.77 298.62 641.00 316.50 641.00 L349.00 641.00 349.00 630.00 Z M522.41 589.63 C522.12 588.88 522.02 585.84 522.19 582.88 L522.50 577.50 531.25 577.21 L540.00 576.92 540.00 583.96 L540.00 591.00 531.47 591.00 C525.17 591.00 522.80 590.64 522.41 589.63 Z M477.00 518.51 L477.00 515.09 483.75 514.80 L490.50 514.50 490.76 479.75 L491.03 445.00 487.51 445.00 C484.16 445.00 484.00 444.84 484.00 441.50 C484.00 438.17 483.83 438.00 480.50 438.00 C477.17 438.00 477.00 437.83 477.00 434.50 L477.00 431.00 484.00 431.00 L491.00 431.00 491.00 427.47 L491.00 423.94 504.75 424.22 C514.85 424.43 518.53 424.83 518.62 425.75 C518.69 426.44 518.81 429.48 518.88 432.50 C519.00 437.92 519.05 438.00 522.00 438.00 C524.77 438.00 525.00 438.27 525.00 441.56 C525.00 444.98 524.87 445.11 521.75 444.81 C519.96 444.64 518.44 443.94 518.38 443.25 C518.31 442.56 518.19 441.10 518.12 440.00 C518.03 438.40 517.29 438.00 514.50 438.00 C511.18 438.00 511.00 438.18 511.00 441.44 C511.00 444.69 511.20 444.90 514.75 445.19 L518.50 445.50 518.73 480.00 L518.96 514.50 525.48 514.80 L532.00 515.09 532.00 518.51 L532.00 521.93 504.50 521.93 L477.00 521.93 477.00 518.51 Z M623.51 521.18 C623.23 520.90 623.00 519.39 623.00 517.83 C623.00 515.71 622.50 514.97 621.00 514.88 C619.90 514.81 618.44 514.69 617.75 514.62 C616.92 514.54 616.40 512.24 616.20 507.75 C615.95 501.87 615.66 500.98 613.95 500.88 C612.88 500.81 611.44 500.69 610.75 500.62 C609.92 500.54 609.40 498.24 609.20 493.75 L608.91 487.00 605.45 487.00 L602.00 487.00 602.00 480.00 L602.00 473.00 598.50 473.00 L595.00 473.00 595.00 466.00 L595.00 459.00 591.50 459.00 L588.00 459.00 588.00 452.00 L588.00 445.00 584.50 445.00 C581.17 445.00 581.00 444.83 581.00 441.50 C581.00 438.17 580.83 438.00 577.50 438.00 C574.17 438.00 574.00 437.83 574.00 434.50 C574.00 431.17 573.83 431.00 570.50 431.00 L567.00 431.00 567.00 438.00 L567.00 445.00 563.50 445.00 C560.16 445.00 560.00 445.16 560.00 448.55 L560.00 452.09 553.25 451.80 C548.76 451.60 546.46 451.08 546.38 450.25 C546.31 449.56 546.19 448.13 546.12 447.06 C546.03 445.64 545.13 445.04 542.75 444.81 C539.88 444.54 539.50 444.15 539.50 441.50 C539.50 438.88 539.91 438.44 542.79 438.00 C544.60 437.73 546.06 437.16 546.04 436.75 C546.02 436.34 546.00 434.90 546.00 433.55 C546.00 431.21 545.67 431.08 539.25 430.80 L532.50 430.50 532.50 427.50 L532.50 424.50 546.25 424.22 L560.00 423.94 560.00 427.47 C560.00 430.84 560.16 431.00 563.50 431.00 C566.83 431.00 567.00 430.83 567.00 427.50 L567.00 424.00 598.50 424.00 L630.00 424.00 630.00 427.50 L630.00 431.00 623.00 431.00 L616.00 431.00 616.00 441.50 L616.00 452.00 619.50 452.00 C622.83 452.00 623.00 452.17 623.00 455.50 C623.00 458.83 623.17 459.00 626.50 459.00 L630.00 459.00 630.00 473.00 L630.00 487.00 633.50 487.00 C636.83 487.00 637.00 486.83 637.00 483.50 C637.00 480.17 637.17 480.00 640.50 480.00 L644.00 480.00 644.00 473.00 L644.00 466.00 647.50 466.00 L651.00 466.00 651.00 459.00 L651.00 452.00 654.50 452.00 L658.00 452.00 658.00 441.50 L658.00 431.00 651.00 431.00 L644.00 431.00 644.00 427.48 L644.00 423.96 664.75 424.23 L685.50 424.50 685.50 427.50 C685.50 430.16 685.11 430.56 682.03 431.00 C678.97 431.44 678.56 431.85 678.53 434.50 C678.50 437.15 678.10 437.56 675.03 438.00 C671.97 438.44 671.56 438.85 671.53 441.50 C671.50 444.13 671.09 444.56 668.14 445.00 L664.77 445.50 664.64 452.00 L664.50 458.50 661.25 458.81 L658.00 459.13 658.00 466.06 L658.00 473.00 654.55 473.00 L651.09 473.00 650.80 479.75 L650.50 486.50 647.29 486.81 L644.09 487.12 643.79 493.81 C643.60 498.25 643.08 500.54 642.25 500.62 C641.56 500.69 640.12 500.81 639.05 500.88 C637.34 500.98 637.05 501.87 636.80 507.75 C636.60 512.24 636.08 514.54 635.25 514.62 C634.56 514.69 633.13 514.81 632.06 514.88 C630.65 514.97 630.04 515.86 629.81 518.20 C629.55 520.91 629.08 521.43 626.76 521.55 C625.26 521.63 623.79 521.46 623.51 521.18 Z M713.67 521.21 C713.45 520.82 713.34 519.26 713.42 517.75 C713.56 515.05 713.46 515.00 707.53 514.88 C704.21 514.82 701.16 514.82 700.75 514.88 C700.34 514.95 700.00 513.42 700.00 511.50 C700.00 508.38 699.70 507.99 697.25 507.88 C695.74 507.82 694.16 507.82 693.75 507.88 C693.34 507.95 693.00 506.42 693.00 504.50 C693.00 501.38 692.70 500.99 690.25 500.88 C688.74 500.82 687.16 500.82 686.75 500.88 C686.34 500.95 686.00 489.97 686.00 476.50 L686.00 452.00 689.50 452.00 L693.00 452.00 693.00 445.00 L693.00 438.00 696.50 438.00 C699.82 438.00 700.00 437.82 700.00 434.56 C700.00 431.42 700.28 431.10 703.22 430.81 C706.05 430.54 706.44 430.14 706.47 427.50 L706.50 424.50 734.25 424.23 L762.00 423.97 762.00 427.48 C762.00 430.84 762.16 431.00 765.50 431.00 C768.83 431.00 769.00 431.17 769.00 434.50 C769.00 437.83 769.17 438.00 772.50 438.00 C775.83 438.00 776.00 438.17 776.00 441.50 C776.00 444.84 776.16 445.00 779.52 445.00 L783.04 445.00 782.77 469.25 C782.56 487.76 782.20 493.53 781.25 493.62 C780.56 493.69 779.12 493.81 778.05 493.88 C776.34 493.98 776.05 494.87 775.80 500.75 C775.60 505.24 775.08 507.54 774.25 507.62 C773.56 507.69 772.13 507.81 771.06 507.88 C769.64 507.97 769.04 508.87 768.81 511.25 C768.64 513.04 767.94 514.56 767.25 514.62 C766.56 514.69 763.52 514.81 760.50 514.88 L755.00 515.00 755.00 518.46 L755.00 521.91 734.53 521.91 C723.27 521.91 713.89 521.60 713.67 521.21 Z M797.64 521.31 C797.29 520.96 797.00 519.39 797.00 517.83 L797.00 515.00 804.00 515.00 L811.00 515.00 811.00 480.00 L811.00 445.00 807.50 445.00 C804.17 445.00 804.00 444.83 804.00 441.50 C804.00 438.17 803.83 438.00 800.50 438.00 C797.17 438.00 797.00 437.83 797.00 434.50 L797.00 431.00 804.00 431.00 L811.00 431.00 811.00 427.50 L811.00 424.00 825.00 424.00 L839.00 424.00 839.00 431.00 L839.00 438.00 842.50 438.00 C845.83 438.00 846.00 437.83 846.00 434.50 C846.00 431.17 846.17 431.00 849.50 431.00 C852.84 431.00 853.00 430.84 853.00 427.47 L853.00 423.94 866.75 424.22 L880.50 424.50 880.53 427.50 C880.56 430.15 880.97 430.56 884.03 431.00 L887.50 431.50 887.50 438.00 L887.50 444.50 884.25 444.81 C881.87 445.04 880.97 445.64 880.88 447.06 C880.81 448.13 880.69 449.56 880.62 450.25 C880.54 451.08 878.24 451.60 873.75 451.80 L867.00 452.09 867.00 448.55 C867.00 445.16 866.84 445.00 863.50 445.00 C860.17 445.00 860.00 444.83 860.00 441.50 C860.00 438.17 860.17 438.00 863.50 438.00 C866.83 438.00 867.00 437.83 867.00 434.50 L867.00 431.00 860.00 431.00 L853.00 431.00 853.00 434.50 C853.00 437.83 852.83 438.00 849.50 438.00 C846.17 438.00 846.00 438.17 846.00 441.50 C846.00 444.83 845.83 445.00 842.50 445.00 L839.00 445.00 839.00 480.00 L839.00 515.00 846.06 515.00 L853.13 515.00 852.81 518.25 L852.50 521.50 825.39 521.73 C810.49 521.85 798.00 521.67 797.64 521.31 Z M741.00 511.56 C741.00 508.32 741.21 508.10 744.71 507.81 C748.09 507.53 748.41 507.24 748.40 504.50 C748.38 501.86 748.78 501.44 751.74 501.00 L755.09 500.50 755.09 476.50 L755.09 452.50 751.79 452.00 L748.50 451.50 748.36 445.00 L748.23 438.50 744.61 438.19 C741.22 437.90 741.00 437.67 741.00 434.44 L741.00 431.00 730.50 431.00 L720.00 431.00 720.00 438.00 L720.00 445.00 716.75 445.00 L713.50 445.00 713.71 469.25 L713.91 493.50 716.91 493.81 C719.88 494.12 719.91 494.19 720.21 500.81 L720.50 507.50 723.75 507.81 C726.56 508.08 727.00 508.50 727.00 510.90 C727.00 512.42 727.30 513.97 727.67 514.33 C728.03 514.70 731.18 515.00 734.67 515.00 L741.00 515.00 741.00 511.56 Z M839.00 441.50 C839.00 438.17 838.83 438.00 835.50 438.00 C832.17 438.00 832.00 438.17 832.00 441.50 C832.00 444.83 832.17 445.00 835.50 445.00 C838.83 445.00 839.00 444.83 839.00 441.50 Z M525.49 436.75 C524.39 433.67 525.70 431.50 528.84 431.19 C531.85 430.89 532.00 431.04 532.00 434.44 C532.00 437.74 531.78 438.00 528.97 438.00 C527.30 438.00 525.74 437.44 525.49 436.75 Z" fill="#ffffff"/>
    </g>
  </g>
</svg>"""

# ---------------------------------------------------------------- Squinix paths
ETC_SQUINIX = "/etc/squinix"
ICON_PATH = os.path.join(ETC_SQUINIX, "icon.svg")
QSS_PATH = os.path.join(ETC_SQUINIX, "styles.qss")
LANG_DIR = os.path.join(ETC_SQUINIX, "languages")


def _etc_candidates(relpath):
    """The real /etc/squinix path first, then a few relative fallbacks for dev/testing."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    return [
        os.path.join(ETC_SQUINIX, relpath),
        os.path.normpath(os.path.join(script_dir, "..", "..", "etc", "squinix", relpath)),
        os.path.normpath(os.path.join(script_dir, "..", "etc", "squinix", relpath)),
        os.path.join(os.getcwd(), "etc", "squinix", relpath),
        os.path.join("etc", "squinix", relpath),
    ]


# Emergency strings used only if /etc/squinix/languages/*.json are missing entirely.
FALLBACK_EN = {
    "pretty_name": "English",
    "title": "Squinix Installer",
    "ui_installer": "Squinix Installer",
    "ui_cancel": "Cancel", "back": "Back", "next": "Next", "install": "Install",
    "quit": "Quit", "ui_retry": "Retry", "ui_step_of": "Step {n} of {total}",
    "ui_loading": "Loading…", "ui_elapsed": "Elapsed:",
    "ui_quit_title": "Quit installation?", "ui_quit_msg": "The system has not been modified yet. Are you sure you want to quit?",
    "step_welcome": "Welcome", "welcome_msg": "Welcome to {distro}!",
    "welcome_sub": "Choose your language to start the guided installation.",
    "locale": "Language",
    "net_checking": "Checking connection…", "net_connected": "Connected to the internet",
    "net_offline": "No internet connection", "net_sub": "Connect to the internet.",
    "err_user": "Fill in the username and hostname.", "err_pass": "The passwords are empty or do not match.",
    "err_disk": "Select a disk to continue.", "finish_msg": "Installation complete!",
}


def load_languages():
    """Each language is a JSON file in /etc/squinix/languages/<code>.json
    (<code> is the two-letter file name); the pretty_name field inside gives
    its display name."""
    texts = {}
    for base in _etc_candidates("languages"):
        try:
            if not os.path.isdir(base):
                continue
            for fname in sorted(os.listdir(base)):
                if not fname.lower().endswith(".json"):
                    continue
                code = os.path.splitext(fname)[0].strip().lower()
                if len(code) != 2 or not code.isalpha():
                    continue
                try:
                    with open(os.path.join(base, fname), "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict) and data:
                        data.setdefault("pretty_name", code.upper())
                        texts[code] = data
                except Exception:
                    continue
            if texts:
                break
        except Exception:
            continue
    if not isinstance(texts.get("en"), dict) or not texts.get("en"):
        texts["en"] = dict(FALLBACK_EN)
    return texts


TEXT = load_languages()
LANG_CODES = sorted(TEXT.keys(), key=lambda c: (c != "en", c))


def lang_pretty(code):
    return str(TEXT.get(code, {}).get("pretty_name") or code.upper())


def get_distro_name():
    """Distro name comes from the NAME field in /etc/os-release."""
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("NAME="):
                        name = line.split("=", 1)[1].strip().strip('"').strip("'")
                        if name:
                            return name
        except Exception:
            continue
    return "Arvor Linux"


DISTRO_NAME = get_distro_name()


def fmt_distro(text):
    return str(text).replace("{distro}", DISTRO_NAME)


def load_qss():
    """Theme comes from /etc/squinix/styles.qss (embedded QSS as fallback)."""
    for path in _etc_candidates("styles.qss"):
        try:
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    qss = f.read()
                if qss.strip():
                    return qss
        except Exception:
            continue
    return STYLES


ICONS_SVG = {
    "smile": '<circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/>',
    "map-pin": '<path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/>',
    "grid": '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>',
    "package": '<line x1="16.5" y1="9.4" x2="7.5" y2="4.21"/><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "hard-drive": '<line x1="22" y1="12" x2="2" y2="12"/><path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><line x1="6" y1="16" x2="6.01" y2="16"/><line x1="10" y1="16" x2="10.01" y2="16"/>',
    "users": '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "file-text": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/>',
    "download-cloud": '<polyline points="8 17 12 21 16 17"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.88 18.09A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.29"/>',
    "check-circle": '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
    "arrow-right": '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
    "arrow-left": '<line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
    "check": '<polyline points="20 6 9 17 4 12"/>',
    "rotate-cw": '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>',
    "eye": '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
    "eye-off": '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
    "monitor": '<rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
    "chevron-down": '<polyline points="6 9 12 15 18 9"/>',
    "chevron-up": '<polyline points="18 15 12 9 6 15"/>',
    "terminal": '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
    "x-circle": '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
    "alert-triangle": '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    "wifi": '<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 15.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>',
    "wifi-off": '<line x1="1" y1="1" x2="23" y2="23"/><path d="M16.72 11.06A10.94 10.94 0 0 1 19 12.55"/><path d="M5 12.55a10.94 10.94 0 0 1 5.17-2.39"/><path d="M10.71 5.05A16 16 0 0 1 22.58 9"/><path d="M1.42 9a15.91 15.91 0 0 1 4.7-2.88"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "network": '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>',
    "power": '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
}


def svg_pixmap(name, color="#ffffff", size=24, stroke=2.0):
    inner = ICONS_SVG.get(name)
    if not inner:
        return QPixmap()
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
           f'stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" stroke-linejoin="round">{inner}</svg>')
    scale = 2
    pm = QPixmap(size * scale, size * scale)
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    QSvgRenderer(QByteArray(svg.encode("utf-8"))).render(painter)
    painter.end()
    pm.setDevicePixelRatio(scale)
    return pm


def svg_icon(name, color="#ffffff", size=18, stroke=2.0):
    return QIcon(svg_pixmap(name, color, size, stroke))


def _render_svg_bytes(data, size, scale=2):
    pm = QPixmap(size * scale, size * scale)
    pm.fill(Qt.GlobalColor.transparent)
    renderer = QSvgRenderer(QByteArray(data))
    if not renderer.isValid():
        return QPixmap()
    painter = QPainter(pm)
    renderer.render(painter)
    painter.end()
    pm.setDevicePixelRatio(scale)
    return pm


def load_logo(size=100):
    # 1) /etc/squinix/icon.svg — the distro logo, in SVG
    for path in _etc_candidates("icon.svg"):
        try:
            if os.path.exists(path):
                with open(path, "rb") as f:
                    pm = _render_svg_bytes(f.read(), size)
                if not pm.isNull():
                    return pm
        except Exception:
            continue
    # 2) distro icon themes shipped by the system
    for sys_path in [
        "/usr/share/icons/hicolor/4000x4000/distributor-logo.png",
        "/usr/share/icons/hicolor/scalable/apps/distributor-logo.svg",
        "/usr/share/pixmaps/arvor.png",
    ]:
        if os.path.exists(sys_path):
            pm = QPixmap(sys_path)
            if not pm.isNull():
                pm = pm.scaled(size * 2, size * 2, Qt.AspectRatioMode.KeepAspectRatio,
                               Qt.TransformationMode.SmoothTransformation)
                pm.setDevicePixelRatio(2)
                return pm
    # 3) SVG embedded in the code (fallback)
    try:
        return _render_svg_bytes(ARVOR_LOGO_SVG.encode("utf-8"), size)
    except Exception:
        return QPixmap()


def tr(lang, key):
    """translations.json first, then English, then the key itself."""
    for table in (TEXT.get(lang, {}), TEXT.get("en", {})):
        if key in table:
            return table[key]
    return key


def guess_ui_lang():
    env = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "").lower()
    code2 = env.replace("-", "_").split("_")[0][:2]
    if code2 in TEXT:
        return code2
    return "en" if "en" in TEXT else next(iter(TEXT), "en")


TITLE_ICONS = {
    "welcome_msg": "smile", "step_network": "wifi", "step_location": "map-pin", "step_keyboard": "grid",
    "step_desktop": "package", "zram_title": "zap", "step_partitions": "hard-drive",
    "step_users": "users", "step_summary": "file-text", "step_install": "download-cloud",
}
AUTO_SUB = {
    "step_location": "ui_sub_location", "step_keyboard": "ui_sub_keyboard",
    "step_desktop": "ui_sub_desktop", "step_partitions": "ui_sub_partitions",
    "step_users": "ui_sub_users", "step_summary": "ui_sub_summary", "step_install": "ui_sub_install",
}
MIN_DISK_GIB = 36
PHASE_THRESHOLDS = (0, 15, 25, 55, 90)
PHASE_KEYS = ("ui_phase_disk", "ui_phase_format", "ui_phase_base", "ui_phase_config", "ui_phase_finish")


def root_share_for_gib(gib):
    if gib < 64:
        return 75
    if gib < 128:
        return 80
    if gib < 256:
        return 85
    return 90


class Spinner(QWidget):
    """Animated loading spinner (arc that grows/shrinks while rotating)."""

    def __init__(self, size=28, color="#4a78ff", track="#dbe4f5", thickness=3, parent=None):
        super().__init__(parent)
        self._angle = 0
        self._color = QColor(color)
        self._track = QColor(track)
        self._thick = thickness
        self.setFixedSize(size, size)
        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.timeout.connect(self._tick)

    def start(self):
        if not self._timer.isActive():
            self._timer.start()

    def stop(self):
        self._timer.stop()
        self.update()

    def _tick(self):
        self._angle = (self._angle + 6) % 720
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        m = self._thick / 2 + 1
        rect = QRectF(m, m, self.width() - 2 * m, self.height() - 2 * m)
        pen = QPen(self._track, self._thick)
        p.setPen(pen)
        p.drawEllipse(rect)
        if not self._timer.isActive():
            return
        pen = QPen(self._color, self._thick)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        span = 50 + 190 * (0.5 + 0.5 * math.sin(math.radians(self._angle)))
        start = -(self._angle * 2) + 90
        p.drawArc(rect, int(start * 16), int(-span * 16))


class StepItem(QWidget):
    """One row of the sidebar: numbered / icon / check badge + label."""

    def __init__(self, number, text, icon_name, parent=None):
        super().__init__(parent)
        self.number = number
        self.icon_name = icon_name
        self._state = None
        self.setObjectName("step_item")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedHeight(46)
        h = QHBoxLayout(self)
        h.setContentsMargins(22, 0, 18, 0)
        h.setSpacing(14)
        self.badge = QLabel()
        self.badge.setFixedSize(26, 26)
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.label = QLabel(text)
        h.addWidget(self.badge)
        h.addWidget(self.label, 1)
        self.set_state("pending")

    def set_text(self, text):
        self.label.setText(text)

    def set_state(self, state):
        if state == self._state:
            return
        self._state = state
        self.badge.clear()
        if state == "done":
            self.setStyleSheet("QWidget#step_item{background:transparent;border-left:3px solid transparent;}")
            self.badge.setStyleSheet("background:#22c55e;border-radius:13px;")
            self.badge.setPixmap(svg_pixmap("check", "#ffffff", 14, 3))
            self.label.setStyleSheet("color:#b6c3d8;font-size:14px;background:transparent;")
        elif state == "current":
            self.setStyleSheet("QWidget#step_item{background:#27344d;border-left:3px solid #4a78ff;}")
            self.badge.setStyleSheet("background:#4a78ff;border-radius:13px;")
            self.badge.setPixmap(svg_pixmap(self.icon_name, "#ffffff", 14, 2.2))
            self.label.setStyleSheet("color:#ffffff;font-size:14px;font-weight:600;background:transparent;")
        else:
            self.setStyleSheet("QWidget#step_item{background:transparent;border-left:3px solid transparent;}")
            self.badge.setStyleSheet("background:transparent;border:1.5px solid #3b4a66;border-radius:13px;"
                                     "color:#7d8ca6;font-size:11px;font-weight:700;")
            self.badge.setText(str(self.number))
            self.label.setStyleSheet("color:#7d8ca6;font-size:14px;background:transparent;")


class PhaseChip(QFrame):
    """One install phase: pending (number) -> active (spinner) -> done (check)."""

    def __init__(self, number, text, parent=None):
        super().__init__(parent)
        self.number = number
        self._state = None
        self.setObjectName("phase_chip")
        self.setMinimumHeight(48)
        h = QHBoxLayout(self)
        h.setContentsMargins(10, 8, 10, 8)
        h.setSpacing(8)
        self.holder = QStackedWidget()
        self.holder.setFixedSize(22, 22)
        self.badge = QLabel()
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.spin = Spinner(22, "#4a78ff", "#cfdcff", 2)
        self.holder.addWidget(self.badge)
        self.holder.addWidget(self.spin)
        self.label = QLabel(text)
        self.label.setWordWrap(True)
        h.addWidget(self.holder)
        h.addWidget(self.label, 1)
        self.set_state("pending")

    def set_text(self, text):
        self.label.setText(text)

    def set_state(self, state):
        if state == self._state:
            return
        self._state = state
        self.badge.clear()
        self.spin.stop()
        if state == "active":
            self.setStyleSheet("QFrame#phase_chip{background:#f0f5ff;border:1.5px solid #4a78ff;border-radius:12px;}")
            self.holder.setCurrentWidget(self.spin)
            self.spin.start()
            self.label.setStyleSheet("color:#1e3a8a;font-size:12px;font-weight:700;background:transparent;")
        elif state == "failed":
            self.setStyleSheet("QFrame#phase_chip{background:#fff1f1;border:1.5px solid #f3b7b7;border-radius:12px;}")
            self.holder.setCurrentWidget(self.badge)
            self.badge.setStyleSheet("background:transparent;")
            self.badge.setPixmap(svg_pixmap("x-circle", "#dc2626", 20, 2.2))
            self.label.setStyleSheet("color:#b02b2b;font-size:12px;font-weight:700;background:transparent;")
        elif state == "done":
            self.setStyleSheet("QFrame#phase_chip{background:#effaf3;border:1px solid #bbf0cf;border-radius:12px;}")
            self.holder.setCurrentWidget(self.badge)
            self.badge.setStyleSheet("background:#22c55e;border-radius:11px;")
            self.badge.setPixmap(svg_pixmap("check", "#ffffff", 13, 3))
            self.label.setStyleSheet("color:#166534;font-size:12px;font-weight:600;background:transparent;")
        else:
            self.setStyleSheet("QFrame#phase_chip{background:#f5f7fb;border:1px solid #e5ebf3;border-radius:12px;}")
            self.holder.setCurrentWidget(self.badge)
            self.badge.setStyleSheet("background:transparent;border:1.5px solid #cbd5e1;border-radius:11px;"
                                     "color:#94a3b8;font-size:11px;font-weight:700;")
            self.badge.setText(str(self.number))
            self.label.setStyleSheet("color:#94a3b8;font-size:12px;background:transparent;")


class NetCheckWorker(QThread):
    result = pyqtSignal(bool)

    def run(self):
        self.result.emit(NetUtils.check_connection())


class NetConnectWorker(QThread):
    result = pyqtSignal(object)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self.fn = fn

    def run(self):
        try:
            self.result.emit(self.fn())
        except Exception:
            self.result.emit(None)


class LoadingOverlay(QWidget):
    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("overlay")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet("QWidget#overlay{background:rgba(245,247,251,225);}")
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.spinner = Spinner(46, "#4a78ff", "#dbe4f5", 4)
        lay.addWidget(self.spinner, 0, Qt.AlignmentFlag.AlignCenter)
        self.hide()

    def begin(self):
        self.setGeometry(self.parentWidget().rect())
        self.raise_()
        self.show()
        self.spinner.start()

    def end(self):
        self.spinner.stop()
        self.hide()


# ------------------------------------------------------------- file system help
FS_HELP_DATA = {
    "xfs": {
        "name": "XFS",
        "icon": "zap",
        "desc_key": "fs_xfs_help",
        "adv": ["fs_xfs_adv_1", "fs_xfs_adv_2", "fs_xfs_adv_3"],
        "trade": [("fs_xfs_to_1", "#dc2626"), ("fs_xfs_to_2", "#d97706")],
    },
    "ext4": {
        "name": "ext4",
        "icon": "monitor",
        "desc_key": "fs_ext4_help",
        "adv": ["fs_ext4_adv_1", "fs_ext4_adv_2"],
        "trade": [("fs_ext4_to_1", "#d97706"), ("fs_ext4_to_2", "#64748b")],
    },
}


class SignalBars(QWidget):
    """Tiny 4-bar Wi-Fi signal strength indicator."""

    def __init__(self, signal, parent=None):
        super().__init__(parent)
        self._pct = max(0, min(100, int(signal or 0)))
        self.setFixedSize(22, 18)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        active = 0
        if self._pct >= 5: active = 1
        if self._pct >= 35: active = 2
        if self._pct >= 60: active = 3
        if self._pct >= 80: active = 4
        heights = (6, 10, 14, 18)
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(4):
            h = heights[i]
            p.setBrush(QColor("#16a34a") if i < active else QColor("#dbe3ee"))
            p.drawRoundedRect(QRectF(i * 6.0, 18.0 - h, 4.0, float(h)), 2.0, 2.0)
        p.end()


class WifiRow(QFrame):
    """One Wi-Fi network in the list: signal bars, SSID, security chip, state."""

    def __init__(self, idx, ssid, signal, security, connected, chip_text, open_text,
                 on_select=None, on_double=None, parent=None):
        super().__init__(parent)
        self.idx = idx
        self._on_select = on_select
        self._on_double = on_double
        self.setObjectName("wifi_row")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(48)

        h = QHBoxLayout(self)
        h.setContentsMargins(12, 6, 12, 6)
        h.setSpacing(12)

        h.addWidget(SignalBars(signal))
        name = QLabel(ssid)
        name.setStyleSheet("font-size:13.5px;font-weight:700;color:#1e293b;background:transparent;border:none;")
        h.addWidget(name, 1)

        chip = QLabel()
        if connected:
            chip.setText(chip_text)
            chip.setStyleSheet("background:#dcfce7;color:#166534;border-radius:8px;padding:3px 9px;font-size:11px;font-weight:700;")
        else:
            chip.setText(security if security else open_text)
            chip.setStyleSheet("background:#eef2f9;color:#64748b;border-radius:8px;padding:3px 9px;font-size:11px;font-weight:700;")
        h.addWidget(chip)

        pct = QLabel(f"{signal}%")
        pct.setFixedWidth(38)
        pct.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        pct.setStyleSheet("font-size:12px;font-weight:700;color:#94a3b8;background:transparent;border:none;")
        h.addWidget(pct)

        self.set_selected(False)

    def set_selected(self, sel):
        if sel:
            self.setStyleSheet("QFrame#wifi_row{background:#f0f5ff;border:1.5px solid #4a78ff;border-radius:12px;}")
        else:
            self.setStyleSheet("QFrame#wifi_row{background:transparent;border:1.5px solid transparent;border-radius:12px;}"
                               "QFrame#wifi_row:hover{background:#f8fafc;border:1.5px solid #e2e8f0;}")

    def mousePressEvent(self, event):
        if self._on_select:
            self._on_select(self.idx)

    def mouseDoubleClickEvent(self, event):
        if self._on_double:
            self._on_double()


class FsHelpPopup(QFrame):
    """Hover card for the file system \"?\": description + advantages / trade-offs."""

    def __init__(self, gui, fs_key, parent=None):
        super().__init__(parent, Qt.WindowType.ToolTip | Qt.WindowType.FramelessWindowHint)
        self.anchor = None
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setStyleSheet("QFrame{background:#ffffff;border:1px solid #d9e1eb;border-radius:16px;}")
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(30)
        shadow.setColor(QColor(23, 32, 51, 60))
        shadow.setOffset(0, 10)
        self.setGraphicsEffect(shadow)

        data = FS_HELP_DATA.get(fs_key) or {}
        self.setFixedWidth(660)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 18, 20, 18)
        outer.setSpacing(12)

        head = QHBoxLayout()
        head.setSpacing(10)
        ic = QLabel()
        ic.setFixedSize(34, 34)
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ic.setPixmap(svg_pixmap(data.get("icon", "file-text"), "#ffffff", 18, 2))
        ic.setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #4a78ff,stop:1 #6f5bff);border-radius:10px;")
        ttl = QLabel(data.get("name", ""))
        ttl.setStyleSheet("font-size:17px;font-weight:800;color:#172033;background:transparent;border:none;")
        head.addWidget(ic)
        head.addWidget(ttl)
        head.addStretch()
        outer.addLayout(head)

        body = QHBoxLayout()
        body.setSpacing(18)
        desc = QLabel(fmt_distro(gui.t(data.get("desc_key", ""))))
        desc.setWordWrap(True)
        desc.setFixedWidth(330)
        desc.setStyleSheet("font-size:12.5px;color:#475569;background:transparent;border:none;")
        body.addWidget(desc)

        side_host = QWidget()
        side_host.setMinimumWidth(250)
        side = QVBoxLayout(side_host)
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(8)
        adv_title = QLabel(gui.t("fs_advantages"))
        adv_title.setStyleSheet("font-size:11px;font-weight:800;letter-spacing:1.2px;color:#15803d;background:transparent;border:none;")
        side.addWidget(adv_title)
        for key in data.get("adv", []):
            row = QHBoxLayout()
            row.setSpacing(8)
            mark = QLabel()
            mark.setFixedSize(16, 16)
            mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
            mark.setPixmap(svg_pixmap("check", "#22c55e", 14, 3))
            txt = QLabel(gui.t(key))
            txt.setWordWrap(True)
            txt.setStyleSheet("font-size:12.5px;font-weight:600;color:#334155;background:transparent;border:none;")
            row.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(txt, 1)
            side.addLayout(row)
        side.addSpacing(8)
        to_title = QLabel(gui.t("fs_tradeoffs"))
        to_title.setStyleSheet("font-size:11px;font-weight:800;letter-spacing:1.2px;color:#b02b2b;background:transparent;border:none;")
        side.addWidget(to_title)
        for key, color in data.get("trade", []):
            row = QHBoxLayout()
            row.setSpacing(8)
            mark = QLabel()
            mark.setFixedSize(10, 10)
            mark.setStyleSheet(f"background:{color};border-radius:3px;")
            txt = QLabel(gui.t(key))
            txt.setWordWrap(True)
            txt.setStyleSheet(f"font-size:12.5px;font-weight:700;color:{color};background:transparent;border:none;")
            row.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(txt, 1)
            side.addLayout(row)
        side.addStretch()
        body.addWidget(side_host, 1)
        outer.addLayout(body)

    def show_near(self, anchor):
        self.anchor = anchor
        # explicit size: totalHeightForWidth() knows how much room the wrapped texts really need
        w = max(self.minimumWidth(), self.maximumWidth() if self.maximumWidth() > 0 else self.minimumWidth())
        need_h = self.layout().totalHeightForWidth(w) + 14
        self.resize(w, max(need_h, 180))
        pos = anchor.mapToGlobal(QPoint(34 - self.width(), anchor.height() + 10))
        try:
            screen = QApplication.primaryScreen().availableGeometry()
        except Exception:
            screen = QRectF(0, 0, 1920, 1080).toRect()
        pos.setX(max(screen.left() + 8, min(pos.x(), screen.right() - self.width() - 8)))
        pos.setY(min(max(screen.top() + 8, pos.y()), screen.bottom() - self.height() - 8))
        self.move(pos)
        self.show()
        self.raise_()

    def enterEvent(self, event):
        if self.anchor is not None:
            self.anchor.cancel_hide()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self.close()
        super().leaveEvent(event)


class HoverHelpButton(QPushButton):
    """Small \"?\" badge — hover the mouse over it to open the FsHelpPopup."""

    def __init__(self, build_popup, parent=None):
        super().__init__("?", parent)
        self._build_popup = build_popup
        self._popup = None
        self._show_timer = QTimer(self)
        self._show_timer.setSingleShot(True)
        self._show_timer.setInterval(120)
        self._show_timer.timeout.connect(self._show_popup)
        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.setInterval(260)
        self._hide_timer.timeout.connect(self._hide_popup)
        self.setFixedSize(24, 24)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet("QPushButton{background:#4a78ff;color:#ffffff;border:none;border-radius:12px;padding:0;font-size:14px;font-weight:800;}"
                           "QPushButton:hover{background:#3868ef;}")

    def cancel_hide(self):
        self._hide_timer.stop()

    def _show_popup(self):
        if self._popup is None:
            try:
                self._popup = self._build_popup()
            except Exception:
                self._popup = None
        if self._popup is not None:
            self._popup.show_near(self)

    def _hide_popup(self):
        if self._popup is not None:
            self._popup.close()

    def enterEvent(self, event):
        self._hide_timer.stop()
        self._show_timer.start()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._show_timer.stop()
        self._hide_timer.start()
        super().leaveEvent(event)

    def hideEvent(self, event):
        self._show_timer.stop()
        self._hide_popup()
        super().hideEvent(event)


class WelcomeSplash(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("splash")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setStyleSheet("QWidget#splash{background:#f5f7fb;}")
        self._gui = None
        self._on_done = None
        self._anims = []
        self._order = []
        self._i = 0
        self._done = False
        self._closed = False

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.logo = QLabel()
        self.logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.logo.setPixmap(load_logo(150))
        self.title = QLabel("")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title.setWordWrap(True)
        self.title.setStyleSheet("font-size:36px;font-weight:800;color:#172033;background:transparent;padding:0 70px;")
        self.spinner = Spinner(34, "#4a78ff", "#dbe4f5", 3)
        self.sub = QLabel("")
        self.sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub.setStyleSheet("font-size:12px;font-weight:700;letter-spacing:2.5px;color:#8a97ad;background:transparent;")

        outer.addWidget(self.logo, 0, Qt.AlignmentFlag.AlignHCenter)
        outer.addSpacing(12)
        outer.addWidget(self.title)
        outer.addSpacing(16)
        outer.addWidget(self.spinner, 0, Qt.AlignmentFlag.AlignHCenter)
        outer.addSpacing(16)
        outer.addWidget(self.sub, 0, Qt.AlignmentFlag.AlignHCenter)

        for w in (self.logo, self.title, self.sub):
            eff = QGraphicsOpacityEffect(w)
            eff.setOpacity(0.0)
            w.setGraphicsEffect(eff)

        self._cycle = QTimer(self)
        self._cycle.setInterval(600)
        self._cycle.timeout.connect(self._next_lang)
        if self.parentWidget() is not None:
            self.parentWidget().installEventFilter(self)

    def eventFilter(self, obj, event):
        if obj is self.parentWidget() and event.type() == QEvent.Type.Resize and self.isVisible():
            self.setGeometry(self.parentWidget().rect())
        return super().eventFilter(obj, event)

    def _fade(self, widget, start, end, duration, on_done=None):
        eff = widget.graphicsEffect()
        anim = QPropertyAnimation(eff, b"opacity", self)
        anim.setDuration(duration)
        anim.setStartValue(float(start))
        anim.setEndValue(float(end))
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        if on_done is not None:
            anim.finished.connect(on_done)
        anim.start()
        self._anims.append(anim)
        return anim

    def _welcome_text(self, code):
        return str(tr(code, "welcome_msg")).replace("{distro}", DISTRO_NAME)

    def _loading_text(self, code):
        return str(tr(code, "ui_loading")).upper()

    def begin(self, gui, on_done):
        self._gui = gui
        self._on_done = on_done
        codes = [c for c in LANG_CODES if c != getattr(gui, "ui_lang", None)]
        if getattr(gui, "ui_lang", None) in LANG_CODES:
            codes.insert(0, gui.ui_lang)      # current language first...
            codes.append(gui.ui_lang)         # ...and also last, so it settles here
        codes = codes[:7]
        self._order = codes
        self.setGeometry(self.parentWidget().rect())
        self.raise_()
        self.show()
        self.spinner.start()
        self.sub.setText(self._loading_text(codes[0]) if codes else gui.t("ui_loading").upper())
        self._fade(self.logo, 0, 1, 700)
        self._fade(self.sub, 0, 1, 700)
        if codes:
            self.title.setText(self._welcome_text(codes[0]))
        self._fade(self.title, 0, 1, 500)
        self._i = 0
        self._cycle.start()

    def _next_lang(self):
        if self._done:
            return
        self._i += 1
        if self._i >= len(self._order):
            self._settle()
            return
        code = self._order[self._i]

        def swap():
            self.title.setText(self._welcome_text(code))
            self._fade(self.title, 0, 1, 320)
            self.sub.setText(self._loading_text(code))
            self._fade(self.sub, 0, 1, 320)

        self._fade(self.title, 1, 0, 200, on_done=swap)
        self._fade(self.sub, 1, 0, 200)

    def _settle(self):
        if self._done:
            return
        self._cycle.stop()
        self._done = True
        code = getattr(self._gui, "ui_lang", None) or ("en" if "en" in TEXT else next(iter(TEXT), "en"))

        def apply():
            self.title.setText(self._welcome_text(code))
            self._fade(self.title, 0, 1, 320)
            self.sub.setText(self._loading_text(code))
            self._fade(self.sub, 0, 1, 320)
            QTimer.singleShot(950, self._close)

        self._fade(self.title, 1, 0, 200, on_done=apply)
        self._fade(self.sub, 1, 0, 200)

    def skip(self):
        if not self._done:
            self._settle()
        else:
            self._close()

    def _close(self):
        if self._closed:
            return
        self._closed = True
        self._cycle.stop()
        self.spinner.stop()
        cb = self._on_done
        self._on_done = None
        self._cb_fired = False

        def fire():
            if self._cb_fired:
                return
            self._cb_fired = True
            if cb:
                cb()

        if self.isVisible():
            eff = QGraphicsOpacityEffect(self)
            self.setGraphicsEffect(eff)
            anim = QPropertyAnimation(eff, b"opacity", self)
            anim.setDuration(420)
            anim.setStartValue(1.0)
            anim.setEndValue(0.0)
            anim.setEasingCurve(QEasingCurve.Type.InCubic)
            anim.finished.connect(self.hide)
            anim.start()
            self._anims.append(anim)
            # fire while the splash is still fading so the welcome page fades
            # in underneath it — no hard cut, no flash of the fully drawn page
            QTimer.singleShot(80, fire)
            QTimer.singleShot(650, fire)   # safety net if the anim stalls
        else:
            self.hide()
            fire()

    def mousePressEvent(self, event):
        self.skip()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.isVisible() and self.parentWidget() is not None:
            self.setGeometry(self.parentWidget().rect())


class NetUtils:
    @staticmethod
    def check_connection():
        if SIMULATE: return True
        try:
            socket.create_connection(("8.8.8.8", 53), timeout=3)
            return True
        except OSError:
            return False

    @staticmethod
    def get_svg_data(name, to_white=False):
        url = f"https://raw.githubusercontent.com/feathericons/feather/master/icons/{name}.svg"
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                data = response.read()
                if to_white:
                    data = data.replace(b'currentColor', b'#ffffff')
                return data
        except:
            return None

def _nmcli_split(line):
    fields, cur, esc = [], "", False
    for ch in line:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            fields.append(cur)
            cur = ""
        else:
            cur += ch
    fields.append(cur)
    return fields


class Sys:
    @staticmethod
    def run(cmd, input_text=None, check=True):
        try:
            args = shlex.split(cmd) if isinstance(cmd, str) else cmd
            r = subprocess.run(args, shell=False, check=check, text=True,
                               input=input_text,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return r.stdout.strip()
        except Exception:
            return None

    @staticmethod
    def run_args(args, input_text=None, check=False):
        try:
            r = subprocess.run(args, shell=False, check=check, text=True,
                               input=input_text,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return r.stdout.strip()
        except Exception:
            return None

    @staticmethod
    def run_result(args):
        try:
            r = subprocess.run(args, shell=False, check=False, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()
        except Exception as e:
            return 1, str(e)

    @staticmethod
    def nmcli_available():
        return SIMULATE or shutil.which("nmcli") is not None

    @staticmethod
    def list_net_devices():
        if SIMULATE:
            return [
                {"device": "eth0", "type": "ethernet", "state": "disconnected"},
                {"device": "wlan0", "type": "wifi", "state": "disconnected"},
            ]
        out = Sys.run_args(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"])
        devs = []
        if out:
            for line in out.splitlines():
                parts = _nmcli_split(line)
                if len(parts) >= 3 and parts[0]:
                    devs.append({"device": parts[0], "type": parts[1], "state": parts[2]})
        return devs

    @staticmethod
    def list_wifi_networks():
        if SIMULATE:
            return [
                {"ssid": "Arvor-5G", "signal": 92, "security": "WPA2"},
                {"ssid": "CasaNet-2.4G", "signal": 71, "security": "WPA2"},
                {"ssid": "ARVOR-LAB", "signal": 54, "security": "WPA3"},
                {"ssid": "Cafe-Free", "signal": 38, "security": ""},
            ]
        Sys.run_args(["nmcli", "radio", "wifi", "on"])
        out = Sys.run_args(["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY", "device", "wifi", "list", "--rescan", "yes"])
        nets = {}
        if out:
            for line in out.splitlines():
                parts = _nmcli_split(line)
                if len(parts) >= 3 and parts[0]:
                    try:
                        signal = int(parts[1])
                    except ValueError:
                        signal = 0
                    nets[parts[0]] = {"ssid": parts[0], "signal": signal, "security": parts[2]}
        return sorted(nets.values(), key=lambda n: -n["signal"])

    @staticmethod
    def wifi_connect(ssid, password):
        if SIMULATE:
            time.sleep(0.8)
            return True
        args = ["nmcli", "device", "wifi", "connect", ssid]
        if password:
            args += ["password", password]
        rc, _ = Sys.run_result(args)
        return rc == 0

    @staticmethod
    def wired_connect(iface):
        if SIMULATE:
            time.sleep(0.8)
            return True
        rc, _ = Sys.run_result(["nmcli", "device", "connect", iface])
        return rc == 0

    @staticmethod
    def active_wifi_ssid():
        if SIMULATE:
            return "Arvor-5G"
        out = Sys.run_args(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show", "--active"])
        if out:
            for line in out.splitlines():
                parts = _nmcli_split(line)
                if len(parts) >= 2 and parts[1] == "802-11-wireless" and parts[0]:
                    return parts[0]
        return None

    @staticmethod
    def list_disks():
        if SIMULATE:
            return [
                {"name": "sda", "size": "500G", "model": "NVMe Samsung SSD 980 PRO", "type": "disk"},
                {"name": "sdb", "size": "1000G", "model": "SATA Crucial MX500 SSD", "type": "disk"},
                {"name": "sdc", "size": "2000G", "model": "Seagate Barracuda HDD", "type": "disk"}
            ]
        o = Sys.run("lsblk -d -n -o NAME,SIZE,MODEL,TYPE -J", check=False)
        if o:
            try: return [d for d in json.loads(o)['blockdevices'] if d['type'] == 'disk']
            except: return []
        return []

    @staticmethod
    def get_uuid(dev):
        if SIMULATE and "sda" in dev: return f"UUID-for-{dev}"
        return Sys.run_args(["blkid", "-s", "UUID", "-o", "value", dev])

    @staticmethod
    def list_locales():
        try:
            with open('/usr/share/i18n/SUPPORTED', 'r') as f:
                return sorted([line.split()[0] for line in f if 'UTF-8' in line])
        except:
            return ["en_US.UTF-8", "pt_BR.UTF-8", "es_ES.UTF-8", "fr_FR.UTF-8", "de_DE.UTF-8"]

    @staticmethod
    def list_keymaps():
        out = Sys.run("localectl list-x11-keymap-layouts", check=False)
        if out: return sorted([l for l in out.split('\n') if l.strip()])
        return sorted(["us", "br", "pt", "es", "fr", "de", "it", "gb"])

    @staticmethod
    def list_timezones():
        out = Sys.run("timedatectl list-timezones", check=False)
        if out: return [t for t in out.split('\n') if t.strip()]
        return ["UTC", "America/New_York", "America/Sao_Paulo", "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Madrid", "Asia/Tokyo"]

    @staticmethod
    def is_vm():
        r = Sys.run("systemd-detect-virt", check=False)
        return r != "none" if r else False

    @staticmethod
    def is_on_battery():
        p = "/sys/class/power_supply"
        if not os.path.exists(p): return False
        for supply in os.listdir(p):
            if supply.startswith("BAT"):
                status_path = os.path.join(p, supply, "status")
                if os.path.exists(status_path):
                    with open(status_path, 'r') as f:
                        if f.read().strip() == "Discharging": return True
        return False

    @staticmethod
    def detect_system_defaults():
        lang_code = "en"
        detected_locale = "en_US.UTF-8"
        detected_keymap = "us"
        detected_tz = "UTC"

        env_lang = os.environ.get("LANG", "") or os.environ.get("LC_ALL", "")
        if not env_lang and os.path.exists("/etc/default/locale"):
            try:
                with open("/etc/default/locale", "r") as f:
                    for line in f:
                        if line.startswith("LANG="):
                            env_lang = line.split("=", 1)[1].strip().strip('"').strip("'")
                            break
            except Exception:
                pass

        if env_lang:
            detected_locale = env_lang
            low = env_lang.lower()
            code2 = low.replace("-", "_").split("_")[0][:2]
            if code2 in TEXT:
                lang_code = code2

        xkb = Sys.run("localectl status", check=False)
        if xkb:
            for line in xkb.split("\n"):
                if "X11 Layout:" in line:
                    detected_keymap = line.split(":", 1)[1].strip().split(",")[0].strip()
                    break
        if detected_keymap == "us":
            q = Sys.run("setxkbmap -query", check=False)
            if q:
                for line in q.split("\n"):
                    if line.startswith("layout:"):
                        detected_keymap = line.split(":", 1)[1].strip().split(",")[0].strip()
                        break

        tz = Sys.run("timedatectl show -p Timezone --value", check=False)
        if tz and tz.strip():
            detected_tz = tz.strip()
        elif os.path.islink("/etc/localtime"):
            try:
                target = os.readlink("/etc/localtime")
                if "zoneinfo/" in target:
                    detected_tz = target.split("zoneinfo/", 1)[1]
            except Exception:
                pass

        return lang_code, detected_locale, detected_keymap, detected_tz

class InstallWorker(QThread):
    log_msg = pyqtSignal(str)
    progress = pyqtSignal(int)
    finished = pyqtSignal(bool)

    def __init__(self, conf, locale):
        super().__init__()
        self.conf = conf
        self.sys_locale = locale
        self.mount = "/mnt/arvor"
        self.mapper = "cryptarvor"

    def target_disk_gib(self):
        name = os.path.basename(self.conf.get("disk") or "")
        try:
            with open(f"/sys/block/{name}/size", "r") as f:
                return int(f.read().strip()) * 512 / (1 << 30)
        except Exception:
            return 0

    def conf_root_pct(self):
        try:
            pct = int(self.conf.get("split_root_pct") or 0)
        except (TypeError, ValueError):
            pct = 0
        if 50 <= pct <= 95:
            return pct
        return root_share_for_gib(self.target_disk_gib())

    def run_cmd(self, cmd, input_text=None):
        self.log_msg.emit(f"== {cmd}")
        if SIMULATE: return True
        try:
            p = subprocess.Popen(cmd, shell=True, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if input_text:
                p.stdin.write(input_text + "\n")
                p.stdin.flush()
            for line in p.stdout:
                self.log_msg.emit(line.strip())
            p.wait()
            return p.returncode == 0
        except Exception as e:
            self.log_msg.emit(f"ERROR: {str(e)}")
            return False

    def simulate_install(self):
        sim_logs = ["==> wipefs -a /dev/sda", "==> parted -s /dev/sda mklabel gpt", "==> mount /dev/arvor_vg/root /mnt/tmp_install", "Installation complete."]
        delay = 10.0 / len(sim_logs)
        for i, msg in enumerate(sim_logs):
            self.log_msg.emit(msg)
            self.progress.emit(int((i + 1) / len(sim_logs) * 100))
            time.sleep(delay)
        self.progress.emit(100)
        self.finished.emit(True)

    def run(self):
        if SIMULATE:
            self.simulate_install()
            return

        self.progress.emit(0)
        d = self.conf["disk"]
        self.log_msg.emit("Starting disk partitioning...")
        self.run_cmd("vgchange -an arvor_vg || true")
        self.run_cmd(f"cryptsetup close {self.mapper} || true")
        self.run_cmd(f"wipefs -a -f {d}")

        self.run_cmd(f"parted -s {d} mklabel gpt")
        self.run_cmd(f"parted -s {d} mkpart ESP fat32 1MiB 513MiB")
        self.run_cmd(f"parted -s {d} set 1 esp on")
        self.run_cmd(f"parted -s {d} mkpart BOOT ext4 513MiB 1537MiB")
        self.run_cmd(f"parted -s {d} mkpart LVM 1537MiB 100%")
        
        self.run_cmd(f"partprobe {d}")
        self.run_cmd("udevadm settle")
        time.sleep(2)
        
        self.progress.emit(15)

        sep = "p" if d[-1].isdigit() else ""
        p1, p2, p3 = f"{d}{sep}1", f"{d}{sep}2", f"{d}{sep}3"

        if self.conf["luks"]:
            self.run_cmd(f"cryptsetup luksFormat --type luks2 {p3} -", self.conf["luks_pass"])
            self.run_cmd(f"cryptsetup open {p3} {self.mapper} -", self.conf["luks_pass"])
            lvm_dev = f"/dev/mapper/{self.mapper}"
        else:
            lvm_dev = p3

        self.run_cmd(f"pvcreate -ff -y {lvm_dev}")
        self.run_cmd(f"vgcreate arvor_vg {lvm_dev}")
        
        vg_size_str = Sys.run("vgs --noheadings --units b --nosuffix -o vg_size arvor_vg", check=False)
        try:
            if not vg_size_str:
                raise ValueError("No output returned from vgs command")
            clean_str = vg_size_str.strip().rstrip("B").rstrip("b")
            vg_size_bytes = int(float(clean_str))
            if vg_size_bytes <= 0:
                raise ValueError(f"Invalid VG size: {vg_size_bytes}")
            root_pct = self.conf_root_pct()
            pool_bytes = int(vg_size_bytes * root_pct / 100)
            pool_mb = pool_bytes // (1024 * 1024)
            if pool_mb <= 0:
                raise ValueError(f"Calculated thin pool size is too small: {pool_mb}MB")
            pool_vsize = f"{pool_mb}M"
            self.log_msg.emit(f"LVM split: root {root_pct}% / VG free {100 - root_pct}%")
        except Exception as e:
            self.log_msg.emit(f"ERROR: Failed to calculate VG thin pool size ({e}). Aborting installation.")
            self.finished.emit(False)
            return

        self.run_cmd(f"lvcreate -L {pool_vsize} -T arvor_vg/arvor_thin_pool")
        self.run_cmd(f"lvcreate -V {pool_vsize} -T arvor_vg/arvor_thin_pool -n root")
        self.run_cmd("lvchange -ay arvor_vg/root")
        self.run_cmd("udevadm settle")

        root_dev = "/dev/mapper/arvor_vg-root"

        self.run_cmd(f"mkfs.vfat -F32 {p1}")
        self.run_cmd(f"mkfs.ext4 -F {p2}")
        
        if self.conf.get("use_ext4"):
            self.run_cmd(f"mkfs.ext4 -F {root_dev}")
            root_fs_type = "ext4"
        else:
            self.run_cmd(f"mkfs.xfs -f {root_dev}")
            root_fs_type = "xfs"
              
        self.run_cmd("udevadm settle")
        time.sleep(2)
        self.progress.emit(25)

        u_root = Sys.get_uuid(root_dev)
        u_boot = Sys.get_uuid(p2)
        u_efi = Sys.get_uuid(p1)
        u_p3 = Sys.get_uuid(p3) if self.conf["luks"] else ""
        f_root = f"UUID={u_root}" if u_root else root_dev
        f_boot = f"UUID={u_boot}" if u_boot else p2
        f_efi = f"UUID={u_efi}" if u_efi else p1
        f_p3 = f"UUID={u_p3}" if u_p3 else p3

        if "UUID=" not in f_root:
            self.log_msg.emit("WARNING: UUID detection failed, using absolute paths in fstab.")

        self.progress.emit(30)

        os.makedirs(self.mount, exist_ok=True)
        self.run_cmd(f"mount {root_dev} {self.mount}")
        os.makedirs(f"{self.mount}/boot", exist_ok=True)
        self.run_cmd(f"mount {p2} {self.mount}/boot")
        os.makedirs(f"{self.mount}/boot/efi", exist_ok=True)
        self.run_cmd(f"mount {p1} {self.mount}/boot/efi")

        if not self.run_cmd(f"debootstrap --arch=amd64 trixie {self.mount} http://deb.debian.org/debian"):
            self.finished.emit(False)
            return
        self.progress.emit(55)
        for m in ["/dev", "/sys", "/proc", "/run"]:
         self.run_cmd(f"mount --rbind {m} {self.mount}{m}")
         self.run_cmd(f"mount --make-rslave {self.mount}{m}")
            
        shutil.copy("/etc/resolv.conf", f"{self.mount}/etc/resolv.conf")

        if os.path.exists("/etc/apt/preferences.d/nextferret"):
            os.makedirs(f"{self.mount}/etc/apt/preferences.d", exist_ok=True)
            shutil.copy2("/etc/apt/preferences.d/nextferret", f"{self.mount}/etc/apt/preferences.d/nextferret")

        for file_path in FILES:
            if os.path.exists(file_path):
                dst = f"{self.mount}{file_path}"
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.islink(file_path):
                    if os.lexists(dst): os.remove(dst)
                    os.symlink(os.readlink(file_path), dst)
                else:
                    shutil.copy2(file_path, dst)
                    if "bin" in file_path:
                        self.run_cmd(f"chmod +x {dst}")

        if os.path.exists("/etc/motd"):
            try:
                os.makedirs(f"{self.mount}/etc", exist_ok=True)
                with open("/etc/motd", "r") as src, open(f"{self.mount}/etc/motd", "w") as dst:
                    dst.write(src.read())
            except: pass

        if os.path.exists("/usr/lib/os-release"):
            os.makedirs(f"{self.mount}/usr/lib", exist_ok=True)
            shutil.copy2("/usr/lib/os-release", f"{self.mount}/usr/lib/os-release")
        elif os.path.exists("/etc/os-release"):
            os.makedirs(f"{self.mount}/usr/lib", exist_ok=True)
            with open("/etc/os-release", "r") as src, open(f"{self.mount}/usr/lib/os-release", "w") as dst:
                dst.write(src.read())

        if os.path.lexists(f"{self.mount}/etc/os-release"):
            os.remove(f"{self.mount}/etc/os-release")
        os.symlink("../usr/lib/os-release", f"{self.mount}/etc/os-release")

        for osf in ["/etc/lsb-release", "/etc/issue", "/etc/issue.net", "/etc/debian_version", "/usr/share/nextferret/credits.txt"]:
            if os.path.lexists(osf):
                dst = f"{self.mount}{osf}"
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.lexists(dst): os.remove(dst)
                if os.path.islink(osf): os.symlink(os.readlink(osf), dst)
                else: shutil.copy2(osf, dst)

        extra_pkgs = self.conf.get("extra_pkgs", "")
        all_pkgs = f"{self.conf['de_pkgs']} {extra_pkgs}".strip()
        de_sh = f"apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold {all_pkgs}\n" if all_pkgs else ""

        creds_path = os.path.join(self.mount, "tmp", ".creds")
        try:
            with open(creds_path, "w") as cf:
                cf.write(f"{self.conf['user']}:{self.conf['pass']}\n")
                cf.write(f"root:{self.conf['pass']}\n")
            os.chmod(creds_path, 0o600)
        except Exception as e:
            self.log_msg.emit(f"ERROR writing credentials file: {e}")
            self.finished.emit(False)
            return

        fstab_sh = f"""
cat << EOF > /etc/fstab
{f_root} /               {root_fs_type}     defaults        0       0
{f_boot} /boot           ext4    defaults        0       2
{f_efi}  /boot/efi       vfat    defaults        0       1
EOF
"""
        if self.conf["luks"]:
            luks_sh = f'echo "{self.mapper} UUID={u_p3} none luks" > /etc/crypttab'
        else:
            luks_sh = ""
            
        swap_mode = self.conf.get("swap_mode", "zram")
        swap_sh = ""
        if swap_mode == "zram":
            swap_sh = """
apt-get install -y --no-install-recommends zram-tools
cat << 'ZRAM_EOF' > /etc/default/zramswap
PERCENT=100
ALGO=zstd
PRIORITY=100
ZRAM_EOF
systemctl enable zramswap || true
"""
        elif swap_mode.startswith("file_"):
            if swap_mode == "file_2g": swap_mb = 2048
            elif swap_mode == "file_4g": swap_mb = 4096
            elif swap_mode == "file_8g": swap_mb = 8192
            elif swap_mode == "file_auto":
                detected_ram_mb = 4096
                try:
                    with open("/proc/meminfo", "r") as f:
                        for line in f:
                            if "MemTotal" in line:
                                detected_ram_mb = int(line.split()[1]) // 1024
                                break
                except Exception: pass
                swap_mb = min(max(2048, detected_ram_mb), 8192)
            else:
                swap_mb = 2048

            swap_sh = f"""
fallocate -l {swap_mb}M /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count={swap_mb}
chmod 600 /swapfile
mkswap /swapfile
echo "/swapfile none swap sw 0 0" >> /etc/fstab
"""

        root_fs_pkgs = ""
        if not self.conf.get("use_ext4"):
            root_fs_pkgs = " xfsprogs"

        user_sh = f"""clean_display_name=\"{self.conf.get('display_name', self.conf['user'])}\"
useradd -m -s /bin/bash -c \"$clean_display_name\" -G sudo {self.conf['user']}
chpasswd < /tmp/.creds
shred -u /tmp/.creds 2>/dev/null || rm -f /tmp/.creds
"""

        script = f"""#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive

if [ -e /etc/motd ] || [ -L /etc/motd ]; then
    cp -a /etc/motd /etc/motd.custom_bak
fi
dpkg-divert --package nextferret-core --add --rename --divert /etc/debian_motd /etc/motd || true
if [ -e /etc/motd.custom_bak ]; then
    mv /etc/motd.custom_bak /etc/motd
fi

echo "deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware" > /etc/apt/sources.list
echo "deb http://security.debian.org/debian-security trixie-security main contrib non-free" >> /etc/apt/sources.list

mkdir -p /etc/apt/preferences.d
cat << 'EOF' > /etc/apt/preferences.d/99-block-desktop-base
Package: desktop-base
Pin: release *
Pin-Priority: -2
EOF


for f in /etc/os-release /usr/lib/os-release /etc/lsb-release /etc/issue /etc/issue.net /etc/debian_version; do
    if [ -e "$f" ] || [ -L "$f" ]; then
        cp -a "$f" "$f.custom_bak"
        dpkg-divert --add --package nextferret-core --rename --divert "$f.distrib" "$f" || true
        mv "$f.custom_bak" "$f"
    fi
done

apt-get update

if [ -f /tmp/nextferret-base.deb ]; then
    apt-get install -y --no-install-recommends /tmp/nextferret-base.deb
fi

dpkg-divert --add --package nextferret-core --rename --divert /usr/bin/old-apt /usr/bin/apt
ln -sf /usr/bin/weld /usr/bin/apt

apt-get install -y --no-install-recommends debootstrap python3 linux-image-amd64 sudo network-manager firmware-linux grub-efi-amd64-signed shim-signed locales keyboard-configuration console-setup ca-certificates plymouth plymouth-themes lvm2 xfsprogs grub-common gawk inotify-tools git make efibootmgr curl xz-utils os-prober ntfs-3g cryptsetup cryptsetup-initramfs thin-provisioning-tools

sed -i "s/^# *{self.sys_locale}/{self.sys_locale}/" /etc/locale.gen || true
locale-gen || true
echo "LANG={self.sys_locale}" > /etc/default/locale

echo 'XKBLAYOUT="{self.conf["keymap"]}"' > /etc/default/keyboard
dpkg-reconfigure -f noninteractive keyboard-configuration

ln -sf /usr/share/zoneinfo/{self.conf["timezone"]} /etc/localtime
systemctl enable NetworkManager

{luks_sh}

userdel -r live 2>/dev/null || true
{user_sh}echo "{self.conf['hostname']}" > /etc/hostname
echo "127.0.1.1    {self.conf['hostname']}" >> /etc/hosts

{de_sh}
{fstab_sh}
{swap_sh}

if [ -d "/usr/share/plymouth/themes/blockchain" ]; then
    plymouth-set-default-theme blockchain || true
fi

mkdir -p /etc/initramfs-tools/conf.d
echo "RESUME=none" > /etc/initramfs-tools/conf.d/resume
echo "MODULES=most" > /etc/initramfs-tools/conf.d/modules

mkdir -p /etc/initramfs-tools/hooks
cat << 'HOOK' > /etc/initramfs-tools/hooks/lvm2
#!/bin/sh
PREREQS=""
prereqs() {{ echo "$PREREQS"; }}
case "$1" in prereqs) prereqs; exit 0;; esac
. /usr/share/initramfs-tools/hook-functions
copy_exec /sbin/lvm /sbin
copy_exec /sbin/lvchange /sbin
copy_exec /sbin/vgchange /sbin
manual_add_modules dm-thin-pool dm_thin_pool dm-mod
HOOK
chmod +x /etc/initramfs-tools/hooks/lvm2

mkdir -p /etc/initramfs-tools/scripts/local-top
cat << 'SCRIPT' > /etc/initramfs-tools/scripts/local-top/activate_lvm
#!/bin/sh
PREREQS="lvm2"
prereqs() {{ echo "$PREREQS"; }}
case "$1" in prereqs) prereqs; exit 0;; esac
vgchange -ay arvor_vg || true
SCRIPT
chmod +x /etc/initramfs-tools/scripts/local-top/activate_lvm

mkdir -p /etc/default
cat > /etc/default/grub <<'EOF'
GRUB_DEFAULT=0
# Dual boot: os-prober is enabled so other systems (e.g. Windows on another
# disk) are listed in the boot menu. When no other OS is found, the timeout
# is reverted to 0 after update-grub, keeping the instant single-boot behaviour.
GRUB_TIMEOUT=10
GRUB_TIMEOUT_STYLE=menu
GRUB_DISTRIBUTOR="Arvor"
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="rd.lvm.lv=arvor_vg/root"
GRUB_DISABLE_OS_PROBER=false
EOF

MEDIA_MP=""
for mp in /run/live/medium /lib/live/mount/medium /cdrom /run/initramfs/live; do
    if findmnt -n "$mp" >/dev/null 2>&1; then MEDIA_MP="$mp"; break; fi
done

if [ -n "$MEDIA_MP" ]; then
    dev="$(findmnt -n -o SOURCE "$MEDIA_MP" || true)"

    case "$dev" in
        /dev/loop*)
            iso="$(losetup -n -o BACK-FILE "$dev" 2>/dev/null || true)"
            [ -n "$iso" ] && dev="$(df -P --output=source "$iso" 2>/dev/null | tail -n1)"
            ;;
    esac

    case "$dev" in
    /dev/*)
        pk="$(lsblk -n -o PKNAME "$dev" 2>/dev/null | head -n1)"
        if [ -n "$pk" ]; then disk="/dev/$pk"; else disk="$dev"; fi
        devs="$(lsblk -lnpo NAME "$disk" 2>/dev/null || true)"
        [ -n "$devs" ] || devs="$dev"

        SKIP=""
        for d in $devs; do
            u="$(blkid -s UUID -o value "$d" 2>/dev/null || true)"
            [ -n "$u" ] || continue
            SKIP="$SKIP $u"
            for efi in $(find "$MEDIA_MP/EFI" -type f -iname '*.efi' 2>/dev/null || true); do
                rel="$(echo "$efi" | sed "s|^$MEDIA_MP||")"
                SKIP="$SKIP $u@$rel"
            done
        done

        if [ -n "$SKIP" ]; then
           printf 'GRUB_OS_PROBER_SKIP_LIST="%s"\\n' "${{SKIP# }}" >> /etc/default/grub
        fi
        ;;
    esac
fi

# A bare timestamp is valid shell syntax, so sh -n won't catch it; GRUB
# executes it while sourcing this file. Comment out only standalone timestamps.
timestamp_re='^[[:space:]]*[0-9]{{4}}(-[0-9]{{2}}){{5}}[[:space:]]*$'
if grep -qE "$timestamp_re" /etc/default/grub; then
    echo "WARNING: Commenting out standalone timestamp line(s) in /etc/default/grub:" >&2
    grep -nE "$timestamp_re" /etc/default/grub >&2
    sed -i -E "/$timestamp_re/s/^/# Ignored stray timestamp: /" /etc/default/grub
fi

# Validate the shell syntax before updating initramfs or installing GRUB.
if ! sh -n /etc/default/grub 2> /tmp/grub-def-syntax.err; then
    echo "ERROR: /etc/default/grub has invalid shell syntax:" >&2
    cat /tmp/grub-def-syntax.err >&2
    grep -n . /etc/default/grub >&2
    exit 1
fi

update-initramfs -c -k all || update-initramfs -u

# Named install -> creates EFI/arvor-linux/grubx64.efi, used by the efibootmgr NVRAM entry
# below. IMPORTANT: --removable must NOT be combined with --bootloader-id here.
grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=arvor-linux --recheck || true

# Separate removable/fallback install -> creates EFI/BOOT/BOOTX64.EFI.
grub-install --target=x86_64-efi --efi-directory=/boot/efi \
             --removable --recheck || true
update-grub

# Dual boot: entries created by os-prober carry an "osprober-" prefix in
# grub.cfg. If no other OS was detected, restore the instant single-boot
# behaviour so plain installs boot exactly as before.
if ! grep -q 'osprober' /boot/grub/grub.cfg 2>/dev/null; then
    sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=0/' /etc/default/grub
    update-grub
fi

weld sync
script -qec "weld upgrade -y -now" /dev/null
script -qec "weld install desktop_base arvorlinux-keyring -y -now" /dev/null
apt-get clean
rm /s.sh
exit 0
"""
        chroot_script_path = os.path.join(self.mount, "s.sh")
        with open(chroot_script_path, "w") as f: f.write(script)
        self.run_cmd(f"chmod +x {chroot_script_path}")
        if not self.run_cmd(f"chroot {self.mount} /s.sh"):
            self.log_msg.emit("ERROR: chroot install script failed (see log above). Aborting before marking install as complete.")
            self.finished.emit(False)
            return
        self.progress.emit(90)

        self.progress.emit(95)

        for m in ["/run", "/sys", "/proc", "/dev/pts", "/dev"]:
            self.run_cmd(f"umount -l {self.mount}{m}")
            
        try: self.run_cmd(f"umount -R {self.mount}")
        except: self.run_cmd(f"umount -l {self.mount}")

        self.run_cmd("vgchange -an arvor_vg || true")
        if self.conf["luks"]: self.run_cmd(f"cryptsetup close {self.mapper}")

        self.progress.emit(100)
        self.finished.emit(True)


class InstallerGUI(QMainWindow):
    def __init__(self, boot=None):
        super().__init__()
        self.swap_modes = [
            ("zram", "swap_zram"),
            ("file_2g", "swap_file_2g"),
            ("file_4g", "swap_file_4g"),
            ("file_8g", "swap_file_8g"),
            ("file_auto", "swap_auto"),
            ("none", "swap_none")
        ]

        if boot is None:
            boot = {
                "locales": Sys.list_locales(),
                "keymaps": Sys.list_keymaps(),
                "timezones": Sys.list_timezones(),
                "defaults": Sys.detect_system_defaults(),
            }
        self.list_of_locales = boot["locales"]
        self.list_of_keymaps = boot["keymaps"]
        self.list_of_timezones = boot["timezones"]

        auto_lang_code, auto_locale, auto_keymap, auto_tz = boot["defaults"]
        self.initial_lang_code = auto_lang_code if auto_lang_code in TEXT else ("en" if "en" in TEXT else next(iter(TEXT)))

        self.lang_defaults = {
            "en": ("en_US.UTF-8", "us", "UTC"),
            "pt": ("pt_BR.UTF-8", "br", "America/Sao_Paulo"),
            "es": ("es_ES.UTF-8", "es", "Europe/Madrid"),
            "fr": ("fr_FR.UTF-8", "fr", "Europe/Paris"),
            "de": ("de_DE.UTF-8", "de", "Europe/Berlin"),
            "gl": ("gl_ES.UTF-8", "gl", "Europe/Madrid")
        }

        default_loc, default_keymap, default_tz = self.lang_defaults.get(self.initial_lang_code, ("en_US.UTF-8", "us", "UTC"))
        self.ui_lang = self.initial_lang_code
        self.sys_locale = auto_locale if auto_locale in self.list_of_locales else default_loc

        self.conf = {
            "hostname": "arvor", "disk": None, "display_name": "", "user": "", "pass": "",
            "luks": False, "luks_pass": "",
            "keymap": auto_keymap if auto_keymap in self.list_of_keymaps else default_keymap,
            "timezone": auto_tz if auto_tz in self.list_of_timezones else default_tz,
            "de_name": "None", "de_pkgs": "", "extra_pkgs": "", "driver_pkgs": "",
            "swap_mode": "zram", "use_ext4": False,
            "split_mode": "auto", "split_root_pct": 0
        }
        self.net_ok = None
        self.net_busy = False
        self.user_manually_edited = False
        self._install_running = False
        self.desktops = [
            ("None (CLI)", ""), ("XFCE", "xfce4 xfce4-goodies lightdm"), ("GNOME", "gnome-core gdm3"),
            ("KDE Plasma", "kde-standard sddm"), ("Cinnamon", "cinnamon-core lightdm"),
            ("MATE", "mate-desktop-environment lightdm"), ("LXQt", "lxqt-core sddm")
        ]
        self.icon_cache = {}
        self.sidebar_icon_cache = {}

        self.steps = ["step_welcome", "step_network", "step_location", "step_keyboard", "step_desktop",
                      "step_zram", "step_partitions", "step_users", "step_summary", "step_install", "step_finish"]
        self.step_keys = ["welcome", "network", "location", "keyboard", "software", "zram", "disk", "users", "summary", "install", "finish"]

        self.preload_icons()
        self.init_ui()

    def t(self, key):
        return tr(self.ui_lang, key)

    def preload_icons(self):
        self.sidebar_icon_names = {"welcome": "smile", "network": "wifi", "location": "map-pin", "keyboard": "grid", "software": "package",
                                   "zram": "zap", "disk": "hard-drive", "users": "users", "summary": "file-text",
                                   "install": "download-cloud", "finish": "check-circle"}
        self.icon_cache = {
            "next": svg_icon("arrow-right", "#ffffff", 18),
            "back": svg_icon("arrow-left", "#475569", 18),
            "install_btn": svg_icon("download", "#ffffff", 18),
            "check_btn": svg_icon("check", "#ffffff", 18),
            "retry": svg_icon("rotate-cw", "#ffffff", 18),
            "power": svg_icon("power", "#ffffff", 18),
        }

    def get_sidebar_icon(self, name): return svg_icon(self.sidebar_icon_names.get(name, ""), "#ffffff", 18)
    def get_nav_icon(self, name): return self.icon_cache.get(name, QIcon())

    def init_ui(self):
        self.setWindowTitle(self.t("title"))
        self.setMinimumSize(1150, 750)

        main_widget = QWidget()
        main_layout = QHBoxLayout(main_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        sidebar_panel = QWidget()
        sidebar_panel.setObjectName("sidebar_panel")
        sidebar_panel.setFixedWidth(280)
        sidebar_panel.setStyleSheet("QWidget#sidebar_panel{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #162033,stop:1 #0f1829);}")
        sidebar_layout = QVBoxLayout(sidebar_panel)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        
        logo_header = QWidget()
        lh = QVBoxLayout(logo_header)
        lh.setContentsMargins(0, 32, 0, 26)
        lh.setSpacing(0)
        lh.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.sidebar_logo = QLabel()
        self.sidebar_logo.setFixedSize(110, 110)
        self.sidebar_logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sidebar_logo.setStyleSheet("background:transparent;border:none;padding:0;")
        self.sidebar_logo.setPixmap(load_logo(100))

        lh.addWidget(self.sidebar_logo, 0, Qt.AlignmentFlag.AlignCenter)
        sidebar_layout.addWidget(logo_header, 0)
        

        steps_wrap = QWidget()
        sl = QVBoxLayout(steps_wrap)
        sl.setContentsMargins(0, 6, 0, 6)
        sl.setSpacing(2)
        self.step_items = []
        for i, s in enumerate(self.steps):
            it = StepItem(i + 1, self.t(s), self.sidebar_icon_names[self.step_keys[i]])
            self.step_items.append(it)
            sl.addWidget(it)
        sl.addStretch()
        sidebar_layout.addWidget(steps_wrap, 1)

        if SIMULATE:
            sim = QLabel("SIMULATION MODE")
            sim.setAlignment(Qt.AlignmentFlag.AlignCenter)
            sim.setStyleSheet("background:#3a2e0f;color:#fbbf24;border-radius:8px;margin:14px 40px;padding:6px;"
                              "font-size:11px;font-weight:700;letter-spacing:1px;")
            sidebar_layout.addWidget(sim)
        else:
            sidebar_layout.addSpacing(18)

        main_layout.addWidget(sidebar_panel)

        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(50, 34, 50, 28)
        right_layout.setSpacing(0)

        self.lbl_step = QLabel("")
        self.lbl_step.setStyleSheet("color:#4a78ff;font-size:12px;font-weight:700;letter-spacing:1.5px;")
        self.wizard_bar = QProgressBar()
        self.wizard_bar.setRange(0, len(self.steps))
        self.wizard_bar.setTextVisible(False)
        self.wizard_bar.setFixedHeight(4)
        self.wizard_bar.setStyleSheet("QProgressBar{background:#e4eaf2;border:none;border-radius:2px;}"
                                      "QProgressBar::chunk{background:#4a78ff;border-radius:2px;}")
        right_layout.addWidget(self.lbl_step)
        right_layout.addSpacing(8)
        right_layout.addWidget(self.wizard_bar)
        right_layout.addSpacing(26)

        self.stack = QStackedWidget()
        self.overlay = LoadingOverlay(self.stack)
        self.build_pages()
        right_layout.addWidget(self.stack, 1)

        self.nav_container = self.create_nav_bar()
        right_layout.addSpacing(14)
        right_layout.addWidget(self.nav_container)

        main_layout.addWidget(right_panel, 1)
        self.setCentralWidget(main_widget)

        self.change_language(self.c_lang.currentIndex() if hasattr(self, 'c_lang') else 0)
        self.refresh_nav()
        self.animate_welcome()

    def start_splash(self):
        """Boot splash: logo + spinner + welcome in every language (click to skip)."""
        self.splash = WelcomeSplash(self)
        self.splash.begin(self, self.animate_welcome)

    def animate_welcome(self, logo=True):
        if not hasattr(self, 'lbl_welcome_title'):
            return
        seq = [(self.welcome_logo, 0), (self.lbl_welcome_title, 130), (self.lbl_welcome_sub, 240),
               (self.net_pill, 340), (self.welcome_card, 460)]
        if not logo:
            seq = seq[1:]
        for a in getattr(self, "_welcome_anims", []):
            a.stop()
        self._welcome_anims = []
        for wgt, delay in seq:
            eff = wgt.graphicsEffect()
            if not isinstance(eff, QGraphicsOpacityEffect):
                eff = QGraphicsOpacityEffect(wgt)
                wgt.setGraphicsEffect(eff)
            eff.setOpacity(0.0)      # hidden until its own fade starts
            anim = QPropertyAnimation(eff, b"opacity", self)
            anim.setDuration(560)
            anim.setStartValue(0.0)
            anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.Type.OutCubic)
            QTimer.singleShot(delay, anim.start)
            self._welcome_anims.append(anim)

    def build_pages(self):
        self.stack.addWidget(self.create_welcome_page())
        self.stack.addWidget(self.create_network_page())
        self.stack.addWidget(self.create_location_page())
        self.stack.addWidget(self.create_keyboard_page())
        self.stack.addWidget(self.create_desktop_page())
        self.stack.addWidget(self.create_zram_page())
        self.stack.addWidget(self.create_partitions_page())
        self.stack.addWidget(self.create_users_page())
        self.stack.addWidget(self.create_summary_page())
        self.stack.addWidget(self.create_install_page())
        self.stack.addWidget(self.create_finish_page())

    def create_nav_bar(self):
        nav_frame = QFrame()
        nav_frame.setObjectName("navbar")
        nav_layout = QHBoxLayout(nav_frame)
        nav_layout.setContentsMargins(0, 18, 0, 0)
        nav_layout.setSpacing(12)

        self.btn_quit = QPushButton(self.t("ui_cancel"))
        self.btn_quit.setProperty("ghost", "true")
        self.btn_quit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_quit.clicked.connect(self.confirm_quit)

        self.btn_back = QPushButton(self.get_nav_icon("back"), self.t("back"))
        self.btn_next = QPushButton(self.get_nav_icon("next"), self.t("next"))
        self.btn_next.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.btn_next.setProperty("primary", "true")
        for b in (self.btn_back, self.btn_next):
            b.setMinimumHeight(46)
            b.setIconSize(QSize(18, 18))
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_back.setMinimumWidth(110)
        self.btn_next.setMinimumWidth(150)
        self.btn_back.clicked.connect(self.go_back)
        self.btn_next.clicked.connect(self.go_next)

        nav_layout.addWidget(self.btn_quit)
        nav_layout.addStretch()
        nav_layout.addWidget(self.btn_back)
        nav_layout.addWidget(self.btn_next)
        return nav_frame

    def confirm_quit(self):
        r = QMessageBox.question(self, self.t("ui_quit_title"), self.t("ui_quit_msg"),
                                 QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                 QMessageBox.StandardButton.No)
        if r == QMessageBox.StandardButton.Yes:
            QApplication.instance().quit()

    def update_sidebar(self):
        if not hasattr(self, 'step_items'):
            return
        idx = max(0, self.stack.currentIndex())
        for i, it in enumerate(self.step_items):
            it.set_state("done" if i < idx else ("current" if i == idx else "pending"))
        if hasattr(self, 'lbl_step'):
            self.lbl_step.setText(self.t("ui_step_of").format(n=idx + 1, total=len(self.steps)).upper())
            self.wizard_bar.setValue(idx + 1)

    def refresh_nav(self):
        """Single place that decides labels / visibility of the bottom buttons for the current page."""
        if not hasattr(self, 'btn_next'):
            return
        idx = max(0, self.stack.currentIndex())
        self.btn_back.setEnabled(idx > 0)
        self.btn_back.setVisible(idx != 10)
        self.btn_quit.setVisible(idx < 9)
        self.btn_next.show()
        if idx == 8:
            self.btn_next.setText(self.t("install"))
            self.btn_next.setIcon(self.get_nav_icon("install_btn"))
        elif idx == 9:
            self.btn_next.setText(self.t("ui_retry"))
            self.btn_next.setIcon(self.get_nav_icon("retry"))
        elif idx == 10:
            self.btn_next.setText(self.t("restart_now"))
            self.btn_next.setIcon(self.get_nav_icon("power"))
        else:
            self.btn_next.setText(self.t("next"))
            self.btn_next.setIcon(self.get_nav_icon("next"))
        self.update_sidebar()

        # on the finish page the nav bar is redundant: the page itself has the
        # centered "Restart now" button; keep it hidden while installing too
        if hasattr(self, 'nav_container'):
            self.nav_container.setVisible(idx != 10 and not self._install_running)

    def create_title(self, text_key, sub_key=None):
        sub_key = sub_key or AUTO_SUB.get(text_key)
        container = QWidget()
        h = QHBoxLayout(container)
        h.setContentsMargins(0, 0, 0, 22)
        h.setSpacing(16)

        icon_name = TITLE_ICONS.get(text_key)
        if icon_name:
            badge = QLabel()
            badge.setFixedSize(54, 54)
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setPixmap(svg_pixmap(icon_name, "#ffffff", 26, 2))
            badge.setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #4a78ff,stop:1 #6f5bff);border-radius:16px;")
            h.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)

        v = QVBoxLayout()
        v.setSpacing(3)
        lbl = QLabel(self.t(text_key))
        lbl.setProperty("text_key", text_key)
        lbl.setProperty("heading", "true")
        v.addWidget(lbl)
        if sub_key:
            sub = QLabel(self.t(sub_key))
            sub.setProperty("text_key", sub_key)
            sub.setProperty("subheading", "true")
            sub.setWordWrap(True)
            v.addWidget(sub)
        h.addLayout(v, 1)
        return container

    def _create_card(self):
        card = QFrame()
        card.setProperty("card", "true")
        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(20)
        shadow.setColor(QColor(0, 0, 0, 12))
        shadow.setOffset(0, 4)
        card.setGraphicsEffect(shadow)
        cl = QVBoxLayout()
        cl.setContentsMargins(25, 25, 25, 25)
        card.setLayout(cl)
        return card, cl

    def _create_label(self, text_key, style="font-weight: 600; color: #334155; margin-bottom: 5px; margin-top: 10px;"):
        lbl = QLabel(self.t(text_key))
        lbl.setStyleSheet(style)
        return lbl

    def _make_combo(self):
        cb = QComboBox()
        cb.setMaxVisibleItems(12)
        view = QListView()
        view.setSpacing(2)
        view.setStyleSheet("background:#ffffff; border:none; outline:none; padding:4px;")
        cb.setView(view)
        cb.setStyleSheet("QComboBox QAbstractItemView { border: none; }")

        original_show = cb.showPopup
        def patched_show():
            original_show()
            popup = cb.view().window()
            popup.setWindowFlags(Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
            popup.setStyleSheet("background:#ffffff; border:1px solid #d9e1eb; border-radius:10px;")
            popup.show()
        cb.showPopup = patched_show
        return cb

    def _create_alert(self, msg_key, alert_type):
        f = QFrame()
        f.setProperty("alert", alert_type)
        hl = QHBoxLayout()
        lbl = QLabel(self.t(msg_key))
        lbl.setProperty("alert-text", alert_type)
        lbl.setProperty("text_key", msg_key)
        lbl.setWordWrap(True)
        hl.addWidget(lbl)
        hl.addStretch()
        f.setLayout(hl)
        return f

    def create_welcome_page(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 6, 0, 0)
        l.setSpacing(0)
        l.addStretch(3)

        # big animated welcome: logo in SVG + welcome message in the current language
        self.welcome_logo = QLabel()
        self.welcome_logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.welcome_logo.setPixmap(load_logo(118))
        self.welcome_logo.setStyleSheet("background:transparent;border:none;")
        self.lbl_welcome_title = QLabel("")
        self.lbl_welcome_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_welcome_title.setWordWrap(True)
        self.lbl_welcome_title.setStyleSheet("font-size:30px;font-weight:800;color:#172033;background:transparent;border:none;padding:0 30px;")
        self.lbl_welcome_sub = QLabel(self.t("welcome_sub"))
        self.lbl_welcome_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_welcome_sub.setWordWrap(True)
        self.lbl_welcome_sub.setStyleSheet("font-size:15px;color:#66758d;background:transparent;border:none;padding:0 40px;")

        l.addWidget(self.welcome_logo, 0, Qt.AlignmentFlag.AlignHCenter)
        l.addSpacing(8)
        l.addWidget(self.lbl_welcome_title)
        l.addWidget(self.lbl_welcome_sub)
        l.addSpacing(16)

        if Sys.is_vm() and not SIMULATE:
            alert = self._create_alert("warn_vm", "warning")
            alert.setMaximumWidth(600)
            l.addWidget(alert, 0, Qt.AlignmentFlag.AlignHCenter)
            l.addSpacing(10)

        if Sys.is_on_battery() and not SIMULATE:
            alert = self._create_alert("warn_power", "danger")
            alert.setMaximumWidth(600)
            l.addWidget(alert, 0, Qt.AlignmentFlag.AlignHCenter)

        l.addSpacing(16)

        # small internet status pill (mirrors the status banner of the network step)
        self.net_pill = QFrame()
        self.net_pill.setObjectName("net_pill")
        self.net_pill.setMaximumWidth(430)
        pl = QHBoxLayout(self.net_pill)
        pl.setContentsMargins(16, 9, 16, 9)
        pl.setSpacing(10)
        self.net_pill_icon = QLabel()
        self.net_pill_icon.setFixedSize(20, 20)
        self.net_pill_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_net_pill = QLabel(self.t("net_checking"))
        self.lbl_net_pill.setStyleSheet("font-size:12.5px;font-weight:700;background:transparent;border:none;")
        self.net_pill_spinner = Spinner(18, "#4a78ff", "#dbe4f5", 2)
        pl.addWidget(self.net_pill_icon)
        pl.addWidget(self.lbl_net_pill, 1)
        pl.addWidget(self.net_pill_spinner)
        l.addWidget(self.net_pill, 0, Qt.AlignmentFlag.AlignHCenter)
        l.addSpacing(18)

        card, cl = self._create_card()
        card.setMaximumWidth(460)
        self.lbl_lang = self._create_label("locale")
        self.c_lang = self._make_combo()
        self.c_lang.blockSignals(True)
        for code in LANG_CODES:
            self.c_lang.addItem(lang_pretty(code), code)
        idx = self.c_lang.findData(self.initial_lang_code)
        self.c_lang.setCurrentIndex(idx if idx >= 0 else 0)
        self.c_lang.blockSignals(False)
        cl.addWidget(self.lbl_lang)
        cl.addWidget(self.c_lang)
        self.welcome_card = card
        l.addWidget(card, 0, Qt.AlignmentFlag.AlignHCenter)

        l.addStretch(5)

        self.c_lang.currentIndexChanged.connect(self.change_language)

        # everything starts invisible — animate_welcome() reveals it
        for wgt in (self.welcome_logo, self.lbl_welcome_title, self.lbl_welcome_sub,
                    self.net_pill, self.welcome_card):
            eff = QGraphicsOpacityEffect(wgt)
            eff.setOpacity(0.0)
            wgt.setGraphicsEffect(eff)
        return w

    def change_language(self, index):
        if hasattr(self, 'c_lang') and 0 <= index < self.c_lang.count():
            code = self.c_lang.itemData(index)
            if isinstance(code, str) and code in TEXT:
                self.ui_lang = code
                loc, keymap, tz = self.lang_defaults.get(code, ("en_US.UTF-8", "us", "UTC"))
                self.sys_locale = loc
                self.conf["keymap"] = keymap
                self.conf["timezone"] = tz

        if hasattr(self, 'c_locale'): self.c_locale.setCurrentText(self.sys_locale)
        if hasattr(self, 'c_key'): self.c_key.setCurrentText(self.conf["keymap"])
        if hasattr(self, 'i_tz'): self.i_tz.setCurrentText(self.conf["timezone"])

        self.setWindowTitle(self.t("title"))
        self.update_sidebar()

        for i, s in enumerate(self.steps):
            if hasattr(self, 'step_items'):
                self.step_items[i].set_text(self.t(s))

        # welcome screen (mentions the distro name, so it is formatted by hand)
        if hasattr(self, 'lbl_welcome_title'):
            self.lbl_welcome_title.setText(fmt_distro(self.t("welcome_msg")))
            self.lbl_welcome_sub.setText(self.t("welcome_sub"))
            self.animate_welcome(logo=False)
        self.update_net_pill()

        if hasattr(self, 'lbl_lang'): self.lbl_lang.setText(self.t("locale"))
        if hasattr(self, 'lbl_loc'): self.lbl_loc.setText(self.t("locale"))
        if hasattr(self, 'lbl_tz'): self.lbl_tz.setText(self.t("tz"))
        if hasattr(self, 'lbl_key'): self.lbl_key.setText(self.t("keymap"))
        if hasattr(self, 'lbl_key_test'): self.lbl_key_test.setText(self.t("lbl_key_test"))
        if hasattr(self, 'i_key_test'): self.i_key_test.setPlaceholderText(self.t("test_keymap"))
        if hasattr(self, 'lbl_de'): self.lbl_de.setText(self.t("de"))
        if hasattr(self, 'lbl_disk'): self.lbl_disk.setText(self.t("disk"))
        if hasattr(self, 'chk_luks'): self.chk_luks.setText(self.t("luks"))
        if hasattr(self, 'lbl_luks_p'): self.lbl_luks_p.setText(self.t("luks_p"))
        if hasattr(self, 'lbl_luks_hint'): self.lbl_luks_hint.setText(self.t("luks_hint"))
        if hasattr(self, 'i_luks_p'): self.i_luks_p.setPlaceholderText(self.t("luks_placeholder"))
        if hasattr(self, 'lbl_host'): self.lbl_host.setText(self.t("host"))
        if hasattr(self, 'lbl_display_name'):
            self.lbl_display_name.setText(self.t("display_name"))
            self.i_display_name.setPlaceholderText(self.t("user_ph"))
        if hasattr(self, 'lbl_user'):
            self.lbl_user.setText(self.t("user_name"))
            self.i_user.setPlaceholderText(self.t("user_ph_slug"))
        if hasattr(self, 'lbl_pass'):
            self.lbl_pass.setText(self.t("pass"))
            self.i_pass.setPlaceholderText(self.t("pass_ph"))
        if hasattr(self, 'lbl_pass_c'):
            self.lbl_pass_c.setText(self.t("pass_c"))
            self.i_pass_c.setPlaceholderText(self.t("pass_c_ph"))
        if hasattr(self, 'lbl_swap'): self.lbl_swap.setText(self.t("lbl_swap"))
        if hasattr(self, 'c_swap'): self.update_swap_options()
        if hasattr(self, 'update_swap_desc'): self.update_swap_desc()
        if hasattr(self, 'update_de_desc'): self.update_de_desc()
        if hasattr(self, 'lbl_apps_header'): self.lbl_apps_header.setText(self.t("apps_header"))
        if hasattr(self, 'lbl_drivers_header'): self.lbl_drivers_header.setText(self.t("drivers_header"))
        if hasattr(self, 'chk_firefox'): self.chk_firefox.setText(self.t("app_firefox"))
        if hasattr(self, 'chk_chromium'): self.chk_chromium.setText(self.t("app_chromium"))
        if hasattr(self, 'chk_office'): self.chk_office.setText(self.t("app_office"))
        if hasattr(self, 'chk_vlc'): self.chk_vlc.setText(self.t("app_vlc"))
        if hasattr(self, 'chk_nvidia'): self.chk_nvidia.setText(self.t("drv_nvidia"))
        if hasattr(self, 'chk_firmware'): self.chk_firmware.setText(self.t("drv_firmware"))
        if hasattr(self, 'chk_mediatek'): self.chk_mediatek.setText(self.t("drv_mediatek"))
        if hasattr(self, 'rb_net_wired'): self.rb_net_wired.setText(self.t("net_wired"))
        if hasattr(self, 'rb_net_wifi'): self.rb_net_wifi.setText(self.t("net_wifi"))
        if hasattr(self, 'lbl_net_wired_hint'): self.lbl_net_wired_hint.setText(self.t("net_wired_hint"))
        if hasattr(self, 'lbl_wired_iface'): self.lbl_wired_iface.setText(self.t("net_iface"))
        if hasattr(self, 'btn_wired_connect'): self.btn_wired_connect.setText(self.t("net_connect"))
        if hasattr(self, 'btn_net_scan'): self.btn_net_scan.setText(self.t("net_scan"))
        if hasattr(self, 'i_net_pass'): self.i_net_pass.setPlaceholderText(self.t("net_pass_ph"))
        if hasattr(self, 'btn_wifi_connect'): self.btn_wifi_connect.setText(self.t("net_connect"))
        if hasattr(self, 'btn_net_recheck'): self.btn_net_recheck.setText(self.t("net_recheck"))
        if getattr(self, 'wifi_scanned', False):
            self.populate_wifi_list(getattr(self, 'wifi_nets', []))
        if hasattr(self, 'lbl_split'): self.lbl_split.setText(self.t("lbl_split"))
        if hasattr(self, 'rb_split_auto'): self.rb_split_auto.setText(self.t("split_auto"))
        if hasattr(self, 'rb_split_manual'): self.rb_split_manual.setText(self.t("split_manual"))
        if hasattr(self, 'lbl_split_root'): self.lbl_split_root.setText(self.t("split_root"))
        if hasattr(self, 'update_split_hint'): self.update_split_hint()
        if hasattr(self, 'lbl_net_status'): self.refresh_net_status()

        if hasattr(self, 'btn_back'): self.btn_back.setText(self.t("back"))
        if hasattr(self, 'btn_quit'): self.btn_quit.setText(self.t("ui_cancel"))
        if hasattr(self, 'btn_restart'): self.btn_restart.setText(self.t("restart_now"))
        if hasattr(self, 'phase_chips'):
            for i, chip in enumerate(self.phase_chips):
                chip.set_text(self.t(PHASE_KEYS[i]))
        self.refresh_nav()

        # the "?" popups are rebuilt on the next hover so they follow the language
        for btn in self.findChildren(HoverHelpButton):
            btn._popup = None

        for i in range(self.stack.count()):
            page = self.stack.widget(i)
            target = page.widget() if isinstance(page, QScrollArea) else page
            if target:
                for child in target.findChildren(QLabel):
                    if child.property("text_key"):
                        child.setText(self.t(child.property("text_key")))

        if hasattr(self, 'update_disk_preview'):
            self.update_disk_preview()

    def create_network_page(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;background:transparent;} QWidget#network_container{background:transparent;}")

        w = QWidget()
        w.setObjectName("network_container")
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 8, 0)
        l.addWidget(self.create_title("step_network", "net_sub"))

        card, cl = self._create_card()
        cl.setSpacing(12)

        # ---- connection status banner -----------------------------------
        self.net_status_frame = QFrame()
        self.net_status_frame.setObjectName("net_status")
        sh = QHBoxLayout(self.net_status_frame)
        sh.setContentsMargins(18, 10, 18, 10)
        sh.setSpacing(12)
        self.net_status_icon = QLabel()
        self.net_status_icon.setFixedSize(28, 28)
        self.net_status_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_net_status = QLabel(self.t("net_checking"))
        self.lbl_net_status.setStyleSheet("font-size:14px;font-weight:700;background:transparent;border:none;")
        self.net_spinner = Spinner(24, "#4a78ff", "#dbe4f5", 3)
        self.net_spinner.hide()
        self.btn_net_recheck = QPushButton(self.t("net_recheck"))
        self.btn_net_recheck.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_net_recheck.setIcon(svg_icon("rotate-cw", "#ffffff", 15))
        self.btn_net_recheck.setIconSize(QSize(15, 15))
        self.btn_net_recheck.setStyleSheet("QPushButton{background:#4a78ff;color:#fff;border:none;border-radius:10px;padding:8px 16px;font-size:12px;font-weight:700;}"
                                           "QPushButton:hover{background:#3868ef;}"
                                           "QPushButton:disabled{background:#c9d6f2;}")
        self.btn_net_recheck.clicked.connect(self.run_net_check)
        sh.addWidget(self.net_status_icon)
        sh.addWidget(self.lbl_net_status, 1)
        sh.addWidget(self.net_spinner)
        sh.addWidget(self.btn_net_recheck)
        cl.addWidget(self.net_status_frame)

        # ---- connection type: Ethernet / Wi-Fi ---------------------------
        self.rb_net_wired = QRadioButton()
        self.rb_net_wifi = QRadioButton()
        self.rb_net_wifi.setChecked(True)
        self.net_mode_group = QButtonGroup(self)
        self.net_mode_group.addButton(self.rb_net_wired)
        self.net_mode_group.addButton(self.rb_net_wifi)
        mode_row = QHBoxLayout()
        mode_row.setSpacing(14)
        mode_row.addWidget(self._make_net_card(self.rb_net_wired, "network", "net_wired", "ui_net_wired_d"), 1)
        mode_row.addWidget(self._make_net_card(self.rb_net_wifi, "wifi", "net_wifi", "ui_net_wifi_d"), 1)
        cl.addLayout(mode_row)

        self.net_stack = QStackedWidget()

        # ---- Ethernet pane -------------------------------------------------
        wired_box = QFrame()
        wired_box.setObjectName("net_box")
        wired_box.setStyleSheet("QFrame#net_box{background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;}")
        wv = QVBoxLayout(wired_box)
        wv.setContentsMargins(16, 12, 16, 12)
        wv.setSpacing(8)
        self.lbl_net_wired_hint = QLabel(self.t("net_wired_hint"))
        self.lbl_net_wired_hint.setWordWrap(True)
        self.lbl_net_wired_hint.setStyleSheet("color:#64748b;font-size:12px;background:transparent;border:none;")
        self.lbl_wired_iface = QLabel(self.t("net_iface"))
        self.lbl_wired_iface.setStyleSheet("font-weight:600;color:#334155;background:transparent;border:none;")
        self.c_wired_if = self._make_combo()
        self.btn_wired_connect = QPushButton(self.t("net_connect"))
        self.btn_wired_connect.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_wired_connect.setStyleSheet("QPushButton{background:#4a78ff;color:#fff;border:none;border-radius:12px;padding:11px 24px;font-weight:600;}"
                                             "QPushButton:hover{background:#3868ef;}"
                                             "QPushButton:disabled{background:#c9d6f2;color:#fff;}")
        self.btn_wired_connect.clicked.connect(self.connect_wired)
        wired_row = QHBoxLayout()
        wired_row.setSpacing(10)
        wired_row.addWidget(self.c_wired_if, 1)
        wired_row.addWidget(self.btn_wired_connect)
        wv.addWidget(self.lbl_net_wired_hint)
        wv.addWidget(self.lbl_wired_iface)
        wv.addLayout(wired_row)

        # ---- Wi-Fi pane ------------------------------------------------------
        wifi_box = QFrame()
        wifi_box.setObjectName("net_box2")
        wifi_box.setStyleSheet("QFrame#net_box2{background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;}")
        wiv = QVBoxLayout(wifi_box)
        wiv.setContentsMargins(16, 12, 16, 12)
        wiv.setSpacing(8)

        head = QHBoxLayout()
        head.setSpacing(10)
        self.lbl_wifi_title = QLabel(self.t("net_wifi_title"))
        self.lbl_wifi_title.setProperty("text_key", "net_wifi_title")
        self.lbl_wifi_title.setStyleSheet("font-size:14px;font-weight:700;color:#1e293b;background:transparent;border:none;")
        head.addWidget(self.lbl_wifi_title, 1)
        self.btn_net_scan = QPushButton(self.t("net_scan"))
        self.btn_net_scan.setProperty("text_key", "net_scan")
        self.btn_net_scan.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_net_scan.setIcon(svg_icon("rotate-cw", "#4a78ff", 15))
        self.btn_net_scan.setIconSize(QSize(15, 15))
        self.btn_net_scan.setStyleSheet("QPushButton{background:#fff;border:1px solid #d9e1eb;border-radius:10px;padding:8px 16px;color:#314056;font-weight:600;font-size:12px;}"
                                        "QPushButton:hover{border-color:#4a78ff;color:#4a78ff;}"
                                        "QPushButton:disabled{color:#a3afc2;border-color:#e5ebf3;}")
        self.btn_net_scan.clicked.connect(self.scan_wifi)
        head.addWidget(self.btn_net_scan)
        wiv.addLayout(head)

        self.wifi_nets = []
        self.wifi_row_widgets = []
        self.wifi_selected = -1
        self.wifi_scanned = False
        self.wifi_stack = QStackedWidget()
        self.lbl_wifi_empty = QLabel(self.t("net_scanning"))
        self.lbl_wifi_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_wifi_empty.setMinimumHeight(150)
        self.lbl_wifi_empty.setStyleSheet("background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;color:#94a3b8;font-size:13px;font-weight:600;")
        self.wifi_rows_host = QWidget()
        self.wifi_rows_layout = QVBoxLayout(self.wifi_rows_host)
        self.wifi_rows_layout.setContentsMargins(6, 6, 6, 6)
        self.wifi_rows_layout.setSpacing(3)
        self.wifi_scroll = QScrollArea()
        self.wifi_scroll.setWidgetResizable(True)
        self.wifi_scroll.setWidget(self.wifi_rows_host)
        self.wifi_scroll.setFixedHeight(190)
        self.wifi_scroll.setStyleSheet("QScrollArea{background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;}")
        self.wifi_stack.addWidget(self.lbl_wifi_empty)
        self.wifi_stack.addWidget(self.wifi_scroll)
        self.wifi_stack.setMinimumHeight(160)
        wiv.addWidget(self.wifi_stack)

        self.wifi_panel = QFrame()
        self.wifi_panel.setObjectName("wifi_panel")
        self.wifi_panel.setStyleSheet("QFrame#wifi_panel{background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;}")
        ph = QHBoxLayout(self.wifi_panel)
        ph.setContentsMargins(14, 8, 14, 8)
        ph.setSpacing(12)
        pv = QVBoxLayout()
        pv.setSpacing(2)
        self.lbl_wifi_sel = QLabel("—")
        self.lbl_wifi_sel.setStyleSheet("font-size:13.5px;font-weight:700;color:#1e293b;background:transparent;border:none;")
        self.lbl_wifi_sec = QLabel(self.t("net_choose_hint"))
        self.lbl_wifi_sec.setStyleSheet("font-size:11.5px;color:#64748b;background:transparent;border:none;")
        pv.addWidget(self.lbl_wifi_sel)
        pv.addWidget(self.lbl_wifi_sec)
        ph.addLayout(pv, 1)
        self.net_pass_wrapper, self.i_net_pass = self._make_password_field()
        self.net_pass_wrapper.setFixedWidth(250)
        self.i_net_pass.setPlaceholderText(self.t("net_pass_ph"))
        self.i_net_pass.returnPressed.connect(self.connect_wifi)
        self.net_pass_wrapper.hide()
        self.btn_wifi_connect = QPushButton(self.t("net_connect"))
        self.btn_wifi_connect.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_wifi_connect.setStyleSheet("QPushButton{background:#4a78ff;color:#fff;border:none;border-radius:12px;padding:11px 24px;font-weight:600;}"
                                            "QPushButton:hover{background:#3868ef;}"
                                            "QPushButton:disabled{background:#c9d6f2;color:#fff;}")
        self.btn_wifi_connect.setEnabled(False)
        self.btn_wifi_connect.clicked.connect(self.connect_wifi)
        ph.addWidget(self.net_pass_wrapper)
        ph.addWidget(self.btn_wifi_connect)
        wiv.addWidget(self.wifi_panel)

        self.net_stack.addWidget(wired_box)
        self.net_stack.addWidget(wifi_box)
        cl.addWidget(self.net_stack)

        self.rb_net_wired.toggled.connect(lambda on: self.net_stack.setCurrentIndex(0 if on else 1))
        self.rb_net_wifi.toggled.connect(self.on_wifi_tab)
        self.net_stack.setCurrentIndex(0 if self.rb_net_wired.isChecked() else 1)

        if not Sys.nmcli_available():
            alert = self._create_alert("net_err_nmcli", "danger")
            alert_lbl = alert.findChild(QLabel)
            if alert_lbl:
                alert_lbl.setWordWrap(True)
            cl.addWidget(alert)
            self.btn_net_scan.setEnabled(False)
            self.btn_wifi_connect.setEnabled(False)

        self.refresh_net_ifaces()
        self.refresh_net_status()
        has_wifi = any(d.get("type") == "wifi" for d in getattr(self, 'net_devices', []))
        if not has_wifi and self.c_wired_if.currentData():
            self.rb_net_wired.setChecked(True)
        if Sys.nmcli_available():
            self.scan_wifi()

        l.addWidget(card)
        l.addStretch()
        scroll.setWidget(w)
        return scroll

    def _make_net_card(self, radio, icon_name, title_key, desc_key):
        """Selection card for the connection type (Ethernet / Wi-Fi)."""
        card = QFrame()
        card.setObjectName("net_card")
        card.setCursor(Qt.CursorShape.PointingHandCursor)
        h = QHBoxLayout(card)
        h.setContentsMargins(16, 12, 16, 12)
        h.setSpacing(14)
        ic = QLabel()
        ic.setFixedSize(44, 44)
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v = QVBoxLayout()
        v.setSpacing(3)
        radio.setText(self.t(title_key))
        radio.setStyleSheet("QRadioButton{font-size:15px;font-weight:700;color:#1e293b;spacing:10px;background:transparent;}")
        desc = QLabel(self.t(desc_key))
        desc.setProperty("text_key", desc_key)
        desc.setWordWrap(True)
        desc.setStyleSheet("color:#64748b;font-size:12px;background:transparent;border:none;")
        v.addWidget(radio)
        v.addWidget(desc)
        h.addWidget(ic)
        h.addLayout(v, 1)

        def refresh(checked=None):
            if radio.isChecked():
                card.setStyleSheet("QFrame#net_card{background:#f0f5ff;border:2px solid #4a78ff;border-radius:14px;}")
                ic.setStyleSheet("background:#4a78ff;border-radius:12px;border:none;")
                ic.setPixmap(svg_pixmap(icon_name, "#ffffff", 22, 2))
            else:
                card.setStyleSheet("QFrame#net_card{background:#ffffff;border:1.5px solid #d9e1eb;border-radius:14px;} QFrame#net_card:hover{border-color:#4a78ff;}")
                ic.setStyleSheet("background:#eaf0ff;border-radius:12px;border:none;")
                ic.setPixmap(svg_pixmap(icon_name, "#4a78ff", 22, 2))
        radio.toggled.connect(refresh)
        card.mousePressEvent = lambda e: radio.setChecked(True)
        refresh()
        return card

    def refresh_net_status(self, ok="keep"):
        if ok != "keep":
            self.net_ok = ok
        if not hasattr(self, 'lbl_net_status'):
            return
        if self.net_ok is True:
            self.net_status_frame.setStyleSheet("QFrame#net_status{background:#effaf3;border:1px solid #bbf0cf;border-radius:12px;}")
            self.net_status_icon.setPixmap(svg_pixmap("check-circle", "#16a34a", 26, 2))
            self.net_status_icon.show()
            self.lbl_net_status.setText(self.t("net_connected"))
            self.lbl_net_status.setStyleSheet("color:#166534;font-size:14px;font-weight:700;background:transparent;border:none;")
        elif self.net_ok is False:
            self.net_status_frame.setStyleSheet("QFrame#net_status{background:#fff1f1;border:1px solid #f3b7b7;border-radius:12px;}")
            self.net_status_icon.setPixmap(svg_pixmap("wifi-off", "#dc2626", 26, 2))
            self.net_status_icon.show()
            self.lbl_net_status.setText(self.t("net_offline"))
            self.lbl_net_status.setStyleSheet("color:#b02b2b;font-size:14px;font-weight:700;background:transparent;border:none;")
        else:
            self.net_status_frame.setStyleSheet("QFrame#net_status{background:#f0f5ff;border:1px solid #c7d7fe;border-radius:12px;}")
            self.net_status_icon.hide()
            self.lbl_net_status.setText(self.t("net_checking"))
            self.lbl_net_status.setStyleSheet("color:#1e3a8a;font-size:14px;font-weight:700;background:transparent;border:none;")
        self.update_net_pill()

    def update_net_pill(self):
        """Little internet status pill on the welcome page."""
        if not hasattr(self, 'lbl_net_pill'):
            return
        if self.net_ok is True:
            self.net_pill.setStyleSheet("QFrame#net_pill{background:#effaf3;border:1px solid #bbf0cf;border-radius:14px;}")
            self.net_pill_icon.setPixmap(svg_pixmap("check-circle", "#16a34a", 18, 2))
            self.net_pill_icon.show()
            self.net_pill_spinner.stop()
            self.net_pill_spinner.hide()
            self.lbl_net_pill.setText(self.t("net_connected"))
            self.lbl_net_pill.setStyleSheet("font-size:12.5px;font-weight:700;color:#166534;background:transparent;border:none;")
        elif self.net_ok is False:
            self.net_pill.setStyleSheet("QFrame#net_pill{background:#fff1f1;border:1px solid #f3b7b7;border-radius:14px;}")
            self.net_pill_icon.setPixmap(svg_pixmap("wifi-off", "#dc2626", 18, 2))
            self.net_pill_icon.show()
            self.net_pill_spinner.stop()
            self.net_pill_spinner.hide()
            self.lbl_net_pill.setText(self.t("net_offline"))
            self.lbl_net_pill.setStyleSheet("font-size:12.5px;font-weight:700;color:#b02b2b;background:transparent;border:none;")
        else:
            self.net_pill.setStyleSheet("QFrame#net_pill{background:#f0f5ff;border:1px solid #c7d7fe;border-radius:14px;}")
            self.net_pill_icon.hide()
            self.net_pill_spinner.show()
            self.net_pill_spinner.start()
            self.lbl_net_pill.setText(self.t("net_checking"))
            self.lbl_net_pill.setStyleSheet("font-size:12.5px;font-weight:700;color:#1e3a8a;background:transparent;border:none;")

    def run_net_check(self):
        if not hasattr(self, 'lbl_net_status') or self.net_busy:
            return
        self.net_busy = True
        self.btn_net_recheck.setEnabled(False)
        self.net_spinner.start()
        self.net_spinner.show()
        self.lbl_net_status.setText(self.t("net_checking"))
        self.lbl_net_status.setStyleSheet("color:#1e3a8a;font-size:14px;font-weight:700;background:transparent;border:none;")

        def done(ok):
            self.net_busy = False
            self.btn_net_recheck.setEnabled(True)
            self.net_spinner.stop()
            self.net_spinner.hide()
            self.refresh_net_status(ok)

        self.net_check_worker = NetConnectWorker(NetUtils.check_connection)
        self.net_check_worker.result.connect(done)
        self.net_check_worker.start()

    def refresh_net_ifaces(self):
        if not hasattr(self, 'c_wired_if'):
            return
        self.net_devices = Sys.list_net_devices()
        self.c_wired_if.blockSignals(True)
        self.c_wired_if.clear()
        for d in self.net_devices:
            if d.get("type") == "ethernet":
                self.c_wired_if.addItem(f"{d['device']} · {d.get('state', '')}", d["device"])
        if self.c_wired_if.count() == 0:
            self.c_wired_if.addItem(self.t("net_no_iface"), "")
        self.c_wired_if.blockSignals(False)
        self.btn_wired_connect.setEnabled(bool(self.c_wired_if.currentData()) and Sys.nmcli_available())

    def on_wifi_tab(self, active):
        if active and not getattr(self, 'wifi_scanned', False) and Sys.nmcli_available():
            self.scan_wifi()

    def scan_wifi(self):
        if not hasattr(self, 'wifi_rows_layout') or self.net_busy:
            return
        self.net_busy = True
        self.btn_net_scan.setEnabled(False)
        self.wifi_nets = []
        self._select_wifi_row(-1)
        self.lbl_wifi_empty.setText(self.t("net_scanning"))
        self.wifi_stack.setCurrentIndex(0)

        def done(nets):
            self.net_busy = False
            if Sys.nmcli_available():
                self.btn_net_scan.setEnabled(True)
            self.populate_wifi_list(nets)

        self.net_scan_worker = NetConnectWorker(Sys.list_wifi_networks)
        self.net_scan_worker.result.connect(done)
        self.net_scan_worker.start()

    def _select_wifi_row(self, idx):
        """Highlight the chosen network row and refresh the connection panel below."""
        self.wifi_selected = idx
        for i, row in enumerate(getattr(self, 'wifi_row_widgets', []) or []):
            row.set_selected(i == idx)
        nets = getattr(self, 'wifi_nets', []) or []
        if 0 <= idx < len(nets):
            net = nets[idx]
            self.lbl_wifi_sel.setText(net.get("ssid", ""))
            sec = (net.get("security") or "").strip()
            self.lbl_wifi_sec.setText(sec if sec else self.t("net_open"))
            if sec:
                self.net_pass_wrapper.show()
                self.i_net_pass.setEnabled(True)
            else:
                self.net_pass_wrapper.hide()
                self.i_net_pass.clear()
            self.btn_wifi_connect.setEnabled(True)
        else:
            self.lbl_wifi_sel.setText("—")
            self.lbl_wifi_sec.setText(self.t("net_choose_hint"))
            self.net_pass_wrapper.hide()
            self.i_net_pass.clear()
            self.btn_wifi_connect.setEnabled(False)

    def populate_wifi_list(self, nets):
        nets = nets or []
        self.wifi_nets = nets
        self.wifi_scanned = True
        self.wifi_row_widgets = []
        while self.wifi_rows_layout.count():
            item = self.wifi_rows_layout.takeAt(0)
            wgt = item.widget()
            if wgt is not None:
                wgt.setParent(None)   # detach immediately so no ghost row is ever painted
                wgt.deleteLater()
        if nets:
            connected_ssid = Sys.active_wifi_ssid() or getattr(self, "wifi_connected_ssid", None)
            for i, n in enumerate(nets):
                row = WifiRow(i, n.get("ssid", ""), int(n.get("signal") or 0),
                              (n.get("security") or "").strip(),
                              connected=(n.get("ssid", "") == connected_ssid),
                              chip_text=self.t("net_connected_chip"), open_text=self.t("net_open"),
                              on_select=self._select_wifi_row, on_double=self.connect_wifi)
                self.wifi_rows_layout.addWidget(row)
                self.wifi_row_widgets.append(row)
            self.wifi_rows_layout.addStretch()
            self.wifi_stack.setCurrentIndex(1)
        else:
            self.lbl_wifi_empty.setText(self.t("net_no_wifi"))
            self.wifi_stack.setCurrentIndex(0)
        prev = getattr(self, "wifi_selected", -1)
        self._select_wifi_row(prev if 0 <= prev < len(nets) else -1)

    def connect_wifi(self):
        if not hasattr(self, 'wifi_rows_layout') or self.net_busy:
            return
        nets = getattr(self, 'wifi_nets', None) or []
        idx = getattr(self, 'wifi_selected', -1)
        if not (0 <= idx < len(nets)):
            QMessageBox.warning(self, "Wi-Fi", self.t("net_pick"))
            return
        net = nets[idx]
        ssid = net.get("ssid") or ""
        password = self.i_net_pass.text() if net.get("security") else ""
        self.net_busy = True
        self.btn_wifi_connect.setEnabled(False)
        self.btn_net_scan.setEnabled(False)
        self.net_spinner.start()
        self.net_spinner.show()
        self.lbl_net_status.setText(self.t("net_connecting"))
        self.lbl_net_status.setStyleSheet("color:#1e3a8a;font-size:14px;font-weight:700;background:transparent;border:none;")

        def done(ok):
            self.net_busy = False
            self.btn_wifi_connect.setEnabled(True)
            if Sys.nmcli_available():
                self.btn_net_scan.setEnabled(True)
            self.net_spinner.stop()
            self.net_spinner.hide()
            if ok:
                self.wifi_connected_ssid = ssid
                self.i_net_pass.clear()
                self.refresh_net_ifaces()
                self.run_net_check()
                self.populate_wifi_list(nets)
            else:
                self.refresh_net_status(False)
                QMessageBox.warning(self, "Wi-Fi", self.t("net_fail"))

        self.net_conn_worker = NetConnectWorker(lambda: Sys.wifi_connect(ssid, password))
        self.net_conn_worker.result.connect(done)
        self.net_conn_worker.start()

    def connect_wired(self):
        if not hasattr(self, 'c_wired_if') or self.net_busy:
            return
        iface = self.c_wired_if.currentData()
        if not iface:
            return
        self.net_busy = True
        self.btn_wired_connect.setEnabled(False)
        self.net_spinner.start()
        self.net_spinner.show()
        self.lbl_net_status.setText(self.t("net_connecting"))
        self.lbl_net_status.setStyleSheet("color:#1e3a8a;font-size:14px;font-weight:700;background:transparent;border:none;")

        def done(ok):
            self.net_busy = False
            self.btn_wired_connect.setEnabled(True)
            self.net_spinner.stop()
            self.net_spinner.hide()
            if ok:
                self.refresh_net_ifaces()
                self.run_net_check()
            else:
                self.refresh_net_status(False)
                QMessageBox.warning(self, "Ethernet", self.t("net_fail"))

        self.net_conn_worker = NetConnectWorker(lambda: Sys.wired_connect(iface))
        self.net_conn_worker.result.connect(done)
        self.net_conn_worker.start()

    def create_location_page(self):
        w = QWidget()
        l = QVBoxLayout()
        l.addWidget(self.create_title("step_location"))
        card, cl = self._create_card()

        self.lbl_loc = self._create_label("locale")
        self.c_locale = self._make_combo()
        self.c_locale.addItems(self.list_of_locales)
        self.c_locale.setCurrentText(self.sys_locale)

        self.lbl_tz = self._create_label("tz")
        self.i_tz = self._make_combo()
        self.i_tz.addItems(self.list_of_timezones)
        self.i_tz.setCurrentText(self.conf["timezone"])

        cl.addWidget(self.lbl_loc)
        cl.addWidget(self.c_locale)
        cl.addWidget(self.lbl_tz)
        cl.addWidget(self.i_tz)

        l.addWidget(card)
        l.addStretch()
        w.setLayout(l)
        return w

    def create_keyboard_page(self):
        w = QWidget()
        l = QVBoxLayout()
        l.addWidget(self.create_title("step_keyboard"))
        card, cl = self._create_card()

        self.lbl_key = self._create_label("keymap")
        self.c_key = self._make_combo()
        self.c_key.addItems(self.list_of_keymaps)
        self.c_key.setCurrentText(self.conf["keymap"])
        self.c_key.currentTextChanged.connect(self.on_keymap_changed)

        self.lbl_key_test = self._create_label("lbl_key_test")
        self.i_key_test = QLineEdit()
        self.i_key_test.setPlaceholderText(self.t("test_keymap"))

        cl.addWidget(self.lbl_key)
        cl.addWidget(self.c_key)
        cl.addSpacing(15)
        cl.addWidget(self.lbl_key_test)
        cl.addWidget(self.i_key_test)
        l.addWidget(card)
        l.addStretch()
        w.setLayout(l)
        return w

    def on_keymap_changed(self, keymap):
        self.conf["keymap"] = keymap
        if not SIMULATE:
            Sys.run(f"setxkbmap {keymap}", check=False)

    def create_desktop_page(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;background:transparent;} QWidget#desktop_container{background:transparent;}")

        w = QWidget()
        w.setObjectName("desktop_container")
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 8, 0)
        l.addWidget(self.create_title("step_desktop"))
        card, cl = self._create_card()

        self.lbl_de = self._create_label("de")
        self.c_de = self._make_combo()
        for d in self.desktops: self.c_de.addItem(d[0], d[1])

        de_info_box = QFrame()
        de_info_box.setStyleSheet("background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 12px; padding: 14px; margin-top: 10px;")
        de_info_layout = QVBoxLayout(de_info_box)

        self.lbl_de_desc = QLabel()
        self.lbl_de_desc.setStyleSheet("font-size: 13px; color: #475569; line-height: 1.4;")
        self.lbl_de_desc.setWordWrap(True)
        de_info_layout.addWidget(self.lbl_de_desc)

        self.de_descs_map = {
            "None (CLI)": "de_desc_cli",
            "XFCE": "de_desc_xfce",
            "GNOME": "de_desc_gnome",
            "KDE Plasma": "de_desc_kde",
            "Cinnamon": "de_desc_cinnamon",
            "MATE": "de_desc_mate",
            "LXQt": "de_desc_lxqt"
        }

        def update_de_desc(idx=0):
            name = self.c_de.currentText()
            desc_key = self.de_descs_map.get(name, "de_desc_cli")
            self.lbl_de_desc.setText(self.t(desc_key))

        self.update_de_desc = update_de_desc
        self.c_de.currentIndexChanged.connect(self.update_de_desc)
        self.update_de_desc(0)

        self.c_de.setCurrentIndex(next((i for i, d in enumerate(self.desktops) if d[0] == "XFCE"), 0))
        cl.addWidget(self.lbl_de)
        cl.addLayout(self._make_de_cards())
        cl.addWidget(de_info_box)

        self.lbl_apps_header = self._create_label("apps_header", "font-size: 14px; font-weight: 700; color: #1e293b; margin-top: 18px; margin-bottom: 6px;")
        cl.addWidget(self.lbl_apps_header)

        apps_grid = QGridLayout()
        apps_grid.setSpacing(12)

        self.chk_firefox = QCheckBox(self.t("app_firefox"))
        self.chk_firefox.setChecked(True)
        self.chk_chromium = QCheckBox(self.t("app_chromium"))
        self.chk_office = QCheckBox(self.t("app_office"))
        self.chk_vlc = QCheckBox(self.t("app_vlc"))

        apps_grid.addWidget(self.chk_firefox, 0, 0)
        apps_grid.addWidget(self.chk_chromium, 0, 1)
        apps_grid.addWidget(self.chk_office, 1, 0)
        apps_grid.addWidget(self.chk_vlc, 1, 1)
        cl.addLayout(apps_grid)

        self.lbl_drivers_header = self._create_label("drivers_header", "font-size: 14px; font-weight: 700; color: #1e293b; margin-top: 16px; margin-bottom: 6px;")
        cl.addWidget(self.lbl_drivers_header)

        drivers_grid = QGridLayout()
        drivers_grid.setSpacing(12)

        self.chk_nvidia = QCheckBox(self.t("drv_nvidia"))
        self.chk_firmware = QCheckBox(self.t("drv_firmware"))
        self.chk_firmware.setChecked(True)
        self.chk_mediatek = QCheckBox(self.t("drv_mediatek"))

        drivers_grid.addWidget(self.chk_nvidia, 0, 0)
        drivers_grid.addWidget(self.chk_firmware, 0, 1)
        drivers_grid.addWidget(self.chk_mediatek, 1, 0)
        cl.addLayout(drivers_grid)

        l.addWidget(card)
        l.addStretch()
        scroll.setWidget(w)
        return scroll

    def _make_de_cards(self):
        """Clickable cards that drive the (hidden) self.c_de combo, so the rest of the logic is unchanged."""
        grid = QGridLayout()
        grid.setSpacing(12)
        self.de_cards = []
        for i, (name, _pkgs) in enumerate(self.desktops):
            card = QFrame()
            card.setObjectName("de_card")
            card.setCursor(Qt.CursorShape.PointingHandCursor)
            card.setMinimumHeight(96)
            v = QVBoxLayout(card)
            v.setContentsMargins(10, 14, 10, 12)
            v.setSpacing(8)
            ic = QLabel()
            ic.setFixedSize(40, 40)
            ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
            nm = QLabel(name)
            nm.setAlignment(Qt.AlignmentFlag.AlignCenter)
            nm.setStyleSheet("font-size:13px;font-weight:700;color:#1e293b;background:transparent;border:none;")
            v.addWidget(ic, 0, Qt.AlignmentFlag.AlignHCenter)
            v.addWidget(nm)
            card.mousePressEvent = lambda e, idx=i: self.c_de.setCurrentIndex(idx)
            self.de_cards.append((card, ic, "terminal" if i == 0 else "monitor"))
            grid.addWidget(card, i // 4, i % 4)
        self.c_de.currentIndexChanged.connect(self.refresh_de_cards)
        self.refresh_de_cards()
        return grid

    def refresh_de_cards(self, *_):
        cur = self.c_de.currentIndex()
        for i, (card, ic, icon_name) in enumerate(self.de_cards):
            if i == cur:
                card.setStyleSheet("QFrame#de_card{background:#f0f5ff;border:2px solid #4a78ff;border-radius:14px;}")
                ic.setStyleSheet("background:#4a78ff;border-radius:12px;border:none;")
                ic.setPixmap(svg_pixmap(icon_name, "#ffffff", 20, 2))
            else:
                card.setStyleSheet("QFrame#de_card{background:#ffffff;border:1.5px solid #d9e1eb;border-radius:14px;}"
                                   "QFrame#de_card:hover{border-color:#4a78ff;}")
                ic.setStyleSheet("background:#eaf0ff;border-radius:12px;border:none;")
                ic.setPixmap(svg_pixmap(icon_name, "#4a78ff", 20, 2))

    def create_zram_page(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;background:transparent;} QWidget#zram_container{background:transparent;}")

        w = QWidget()
        w.setObjectName("zram_container")
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 8, 0)
        l.addWidget(self.create_title("zram_title", "zram_sub"))

        card_main, cl_main = self._create_card()

        self.lbl_swap = self._create_label("lbl_swap", "font-weight: 700; color: #1e293b; font-size: 15px; margin-bottom: 6px;")
        self.c_swap = self._make_combo()

        swap_info_box = QFrame()
        swap_info_box.setStyleSheet("background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; margin-top: 12px;")
        swap_info_layout = QVBoxLayout(swap_info_box)

        self.lbl_swap_desc = QLabel()
        self.lbl_swap_desc.setStyleSheet("font-size: 13px; color: #475569; line-height: 1.5;")
        self.lbl_swap_desc.setWordWrap(True)
        swap_info_layout.addWidget(self.lbl_swap_desc)

        self.swap_descs_map = {
            "zram": "swap_desc_zram",
            "file_auto": "swap_desc_file_auto",
            "file_2g": "swap_desc_file_2g",
            "file_4g": "swap_desc_file_4g",
            "file_8g": "swap_desc_file_8g",
            "none": "swap_desc_none"
        }

        def update_swap_desc(idx=0):
            mode = self.c_swap.currentData() if hasattr(self, 'c_swap') and self.c_swap.count() > 0 else "zram"
            desc_key = self.swap_descs_map.get(mode, "swap_desc_zram")
            self.lbl_swap_desc.setText(self.t(desc_key))

        self.update_swap_desc = update_swap_desc
        self.update_swap_options()
        self.c_swap.currentIndexChanged.connect(self.on_swap_mode_changed)
        self.update_swap_desc(0)

        cl_main.addWidget(self.lbl_swap)
        cl_main.addWidget(self.c_swap)
        cl_main.addWidget(swap_info_box)
        l.addWidget(card_main)
        l.addStretch()
        scroll.setWidget(w)
        return scroll

    def update_swap_options(self):
        if not hasattr(self, 'c_swap'): return
        current = self.c_swap.currentData() if self.c_swap.count() > 0 else (self.conf.get("swap_mode") or "zram")
        self.c_swap.blockSignals(True)
        self.c_swap.clear()
        self.c_swap.addItem(self.t("swap_zram"), "zram")
        self.c_swap.addItem(self.t("swap_auto"), "file_auto")
        self.c_swap.addItem(self.t("swap_file_2g"), "file_2g")
        self.c_swap.addItem(self.t("swap_file_4g"), "file_4g")
        self.c_swap.addItem(self.t("swap_file_8g"), "file_8g")
        self.c_swap.addItem(self.t("swap_none"), "none")
        for idx in range(self.c_swap.count()):
            if self.c_swap.itemData(idx) == current:
                self.c_swap.setCurrentIndex(idx)
                break
        self.c_swap.blockSignals(False)
        if hasattr(self, 'update_swap_desc'):
            self.update_swap_desc()

    def on_swap_mode_changed(self, idx):
        if hasattr(self, 'c_swap') and self.c_swap.count() > 0:
            self.conf["swap_mode"] = self.c_swap.currentData() or "zram"
            if hasattr(self, 'update_swap_desc'):
                self.update_swap_desc()

    def _make_password_field(self, enabled=True):
        wrapper = QFrame()
        wrapper.setFixedHeight(44)
        wrapper.setStyleSheet(
            "QFrame{background:#fff;border:1px solid #d9e1eb;border-radius:12px;}"
            "QFrame:focus-within{border:1.5px solid #4a78ff;background:#fbfcff;}"
        )
        h = QHBoxLayout(wrapper)
        h.setContentsMargins(14, 0, 10, 0)
        h.setSpacing(0)
        h.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        field = QLineEdit()
        field.setEchoMode(QLineEdit.EchoMode.Password)
        field.setEnabled(enabled)
        field.setStyleSheet("border:none;background:transparent;padding:0;margin:0;min-height:38px;color:#243042;font-size:14px;")
        btn = QPushButton()
        btn.setIcon(svg_icon("eye", "#64748b", 18))
        btn.setIconSize(QSize(18, 18))
        btn.setFixedSize(34, 30)
        btn.setStyleSheet(
            "QPushButton{border:none;background:transparent;padding:0;margin:0;border-radius:8px;}"
            "QPushButton:hover{background:#eef3ff;}"
        )
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        def toggle():
            if field.echoMode() == QLineEdit.EchoMode.Password:
                field.setEchoMode(QLineEdit.EchoMode.Normal)
                btn.setIcon(svg_icon("eye-off", "#4a78ff", 18))
            else:
                field.setEchoMode(QLineEdit.EchoMode.Password)
                btn.setIcon(svg_icon("eye", "#64748b", 18))
        btn.clicked.connect(toggle)
        h.addWidget(field)
        h.addWidget(btn)
        return wrapper, field

    def _section_header(self, number, text_key):
        row = QWidget()
        h = QHBoxLayout(row)
        h.setContentsMargins(0, 8, 0, 4)
        h.setSpacing(10)
        badge = QLabel(str(number))
        badge.setFixedSize(24, 24)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet("background:#4a78ff;color:#fff;border-radius:12px;font-size:12px;font-weight:700;")
        title = QLabel(self.t(text_key))
        title.setProperty("text_key", text_key)
        title.setStyleSheet("font-size:15px;font-weight:700;color:#1e293b;")
        h.addWidget(badge)
        h.addWidget(title)
        h.addStretch()
        return row

    def _make_fs_card(self, radio, title_text, desc_key, badge_key=None, help_fs=None):
        card = QFrame()
        card.setObjectName("fs_card")
        card.setCursor(Qt.CursorShape.PointingHandCursor)
        v = QVBoxLayout(card)
        v.setContentsMargins(16, 14, 16, 14)
        v.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        radio.setText(title_text)
        radio.setStyleSheet("QRadioButton{font-size:16px;font-weight:700;color:#1e293b;spacing:10px;background:transparent;}")
        top.addWidget(radio)
        if badge_key:
            badge = QLabel(self.t(badge_key))
            badge.setProperty("text_key", badge_key)
            badge.setStyleSheet("background:#dcfce7;color:#166534;border-radius:8px;padding:2px 8px;font-size:11px;font-weight:700;")
            top.addWidget(badge)
        top.addStretch()
        if help_fs:
            top.addWidget(HoverHelpButton(lambda fs=help_fs: FsHelpPopup(self, fs)), 0, Qt.AlignmentFlag.AlignTop)
        v.addLayout(top)

        desc = QLabel(self.t(desc_key))
        desc.setProperty("text_key", desc_key)
        desc.setWordWrap(True)
        desc.setStyleSheet("color:#475569;font-size:12px;background:transparent;")
        v.addWidget(desc)

        def refresh(checked=None):
            if radio.isChecked():
                card.setStyleSheet("QFrame#fs_card{background:#f0f5ff;border:2px solid #4a78ff;border-radius:14px;}")
            else:
                card.setStyleSheet("QFrame#fs_card{background:#ffffff;border:1.5px solid #d9e1eb;border-radius:14px;} QFrame#fs_card:hover{border-color:#4a78ff;}")
        radio.toggled.connect(refresh)
        card.mousePressEvent = lambda e: radio.setChecked(True)
        refresh()
        return card

    def create_partitions_page(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;background:transparent;} QWidget#partitions_container{background:transparent;}")

        w = QWidget()
        w.setObjectName("partitions_container")
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 8, 0)
        l.addWidget(self.create_title("step_partitions"))
        card, cl = self._create_card()
        cl.setSpacing(8)

        cl.addWidget(self._section_header(1, "sec_disk"))
        self.c_disk = self._make_combo()
        self.disks_info = Sys.list_disks()
        for d in self.disks_info:
            self.c_disk.addItem(f"{d.get('model') or 'Disk'} ({d['size']}) - /dev/{d['name']}", f"/dev/{d['name']}")
        cl.addLayout(self._make_disk_cards())

        warn = self._create_alert("disk_warn", "danger")
        self.lbl_disk_warn = warn.findChild(QLabel)
        if self.lbl_disk_warn:
            self.lbl_disk_warn.setWordWrap(True)
            self.lbl_disk_warn.setStyleSheet("font-weight:700;")
        cl.addWidget(warn)
        self.lbl_disk_small = QLabel()
        self.lbl_disk_small.setWordWrap(True)
        self.lbl_disk_small.setStyleSheet("color:#b02b2b;font-size:13px;font-weight:700;")
        self.lbl_disk_small.hide()
        cl.addWidget(self.lbl_disk_small)
        cl.addSpacing(12)

        cl.addWidget(self._section_header(2, "ui_sec_result"))
        self.lbl_disk_legend = QLabel()
        self.lbl_disk_legend.setStyleSheet("color:#64748b;font-size:13px;")
        cl.addWidget(self.lbl_disk_legend)

        self.bar_layout = QHBoxLayout()
        self.bar_layout.setContentsMargins(0, 4, 0, 4)
        self.bar_layout.setSpacing(4)
        colors = ["#6366f1", "#10b981", "#8b5cf6"]
        self.seg_labels = []
        for c in colors:
            seg = QLabel()
            seg.setAlignment(Qt.AlignmentFlag.AlignCenter)
            seg.setMinimumHeight(38)
            seg.setStyleSheet(f"background:{c};color:white;border-radius:8px;font-size:11px;font-weight:700;")
            self.seg_labels.append(seg)
            self.bar_layout.addWidget(seg, 1)
        cl.addLayout(self.bar_layout)

        rows_box = QFrame()
        rows_box.setStyleSheet("QFrame#part_rows{background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;}")
        rows_box.setObjectName("part_rows")
        rv = QVBoxLayout(rows_box)
        rv.setContentsMargins(16, 10, 16, 10)
        rv.setSpacing(6)
        self.preview_rows = []
        for c in colors:
            row = QHBoxLayout()
            row.setSpacing(10)
            dot = QLabel()
            dot.setFixedSize(12, 12)
            dot.setStyleSheet(f"background:{c};border-radius:6px;")
            name = QLabel()
            name.setStyleSheet("font-size:13px;font-weight:700;color:#1e293b;")
            detail = QLabel()
            detail.setStyleSheet("font-size:12px;color:#64748b;")
            size = QLabel()
            size.setStyleSheet("font-size:13px;font-weight:700;color:#1e293b;")
            size.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(dot)
            row.addWidget(name)
            row.addWidget(detail, 1)
            row.addWidget(size)
            rv.addLayout(row)
            self.preview_rows.append((name, detail, size))
        cl.addWidget(rows_box)
        cl.addSpacing(12)

        split_box = QFrame()
        split_box.setObjectName("split_box")
        split_box.setStyleSheet("QFrame#split_box{background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;}")
        sv = QVBoxLayout(split_box)
        sv.setContentsMargins(16, 12, 16, 12)
        sv.setSpacing(8)
        self.lbl_split = QLabel(self.t("lbl_split"))
        self.lbl_split.setStyleSheet("font-size:14px;font-weight:700;color:#1e293b;background:transparent;border:none;")
        self.rb_split_auto = QRadioButton()
        self.rb_split_auto.setChecked(True)
        self.rb_split_manual = QRadioButton()
        self.split_group = QButtonGroup(self)
        self.split_group.addButton(self.rb_split_auto)
        self.split_group.addButton(self.rb_split_manual)
        self.lbl_split_root = QLabel(self.t("split_root"))
        self.lbl_split_root.setStyleSheet("color:#64748b;font-size:12px;font-weight:600;background:transparent;border:none;")
        self.lbl_split_root.hide()
        self.sp_split = QSpinBox()
        self.sp_split.setRange(50, 95)
        self.sp_split.setValue(85)
        self.sp_split.setSuffix("%")
        self.sp_split.setEnabled(False)
        self.sp_split.setButtonSymbols(QSpinBox.ButtonSymbols.UpDownArrows)
        self.sp_split.hide()
        self.sp_split.setFixedHeight(38)
        self.sp_split.setStyleSheet("QSpinBox{background:#fff;border:1px solid #d9e1eb;border-radius:10px;padding:0 12px;font-size:14px;font-weight:700;color:#243042;min-width:90px;selection-background-color:#4a78ff;}"
                                    "QSpinBox:enabled{border:1px solid #4a78ff;}"
                                    "QSpinBox:disabled{color:#a3afc2;background:#f1f4f9;border:1px solid #e5ebf3;}"
                                    "QSpinBox::up-button,QSpinBox::down-button{width:0;height:0;border:none;}")
        split_row = QHBoxLayout()
        split_row.setSpacing(14)
        split_row.addWidget(self._make_fs_card(self.rb_split_auto, self.t("split_auto"), "ui_split_auto_d"), 1)
        split_row.addWidget(self._make_fs_card(self.rb_split_manual, self.t("split_manual"), "ui_split_manual_d"), 1)
        spin_row = QHBoxLayout()
        spin_row.addStretch()
        spin_row.addWidget(self.lbl_split_root)
        spin_row.addWidget(self.sp_split)
        self.lbl_split_info = QLabel()
        self.lbl_split_info.setStyleSheet("font-size:13px;font-weight:700;color:#4a78ff;background:transparent;border:none;")
        self.lbl_split_tiers = QLabel(self.t("split_tiers"))
        self.lbl_split_tiers.setWordWrap(True)
        self.lbl_split_tiers.setStyleSheet("color:#94a3b8;font-size:11.5px;background:transparent;border:none;")
        sv.addWidget(self.lbl_split)
        sv.addLayout(split_row)
        sv.addLayout(spin_row)
        sv.addWidget(self.lbl_split_info)
        sv.addWidget(self.lbl_split_tiers)
        self.rb_split_manual.toggled.connect(self.on_split_mode_changed)
        self.sp_split.valueChanged.connect(self.update_disk_preview)
        cl.addWidget(split_box)
        cl.addSpacing(12)

        self.adv_box = QWidget()
        adv = QVBoxLayout(self.adv_box)
        adv.setContentsMargins(0, 0, 0, 0)
        adv.setSpacing(8)
        self.adv_box.hide()
        self.btn_adv = QPushButton(self.t("ui_advanced"))
        self.btn_adv.setIcon(svg_icon("chevron-down", "#4a78ff", 16))
        self.btn_adv.setIconSize(QSize(16, 16))
        self.btn_adv.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_adv.setStyleSheet("QPushButton{border:none;background:transparent;color:#4a78ff;font-weight:700;font-size:13px;text-align:left;padding:6px 0;} QPushButton:hover{color:#3868ef;}")
        def toggle_adv():
            show = not self.adv_box.isVisible()
            self.adv_box.setVisible(show)
            self.btn_adv.setIcon(svg_icon("chevron-up" if show else "chevron-down", "#4a78ff", 16))
        self.btn_adv.clicked.connect(toggle_adv)
        cl.addWidget(self.btn_adv)
        cl.addWidget(self.adv_box)

        adv.addWidget(self._section_header(3, "sec_fs"))
        self.rb_xfs = QRadioButton()
        self.rb_ext4 = QRadioButton()
        self.rb_xfs.setChecked(True)
        self.fs_group = QButtonGroup(self)
        self.fs_group.addButton(self.rb_xfs)
        self.fs_group.addButton(self.rb_ext4)

        fs_row = QHBoxLayout()
        fs_row.setSpacing(14)
        fs_row.addWidget(self._make_fs_card(self.rb_xfs, "XFS", "fs_xfs_desc", "fs_default_badge", help_fs="xfs"), 1)
        fs_row.addWidget(self._make_fs_card(self.rb_ext4, "Ext4", "fs_ext4_desc", help_fs="ext4"), 1)
        adv.addLayout(fs_row)
        self.lbl_fs_hint = QLabel(self.t("ui_fs_help_hint"))
        self.lbl_fs_hint.setProperty("text_key", "ui_fs_help_hint")
        self.lbl_fs_hint.setStyleSheet("color:#94a3b8;font-size:11.5px;background:transparent;border:none;")
        adv.addWidget(self.lbl_fs_hint)
        self.rb_xfs.toggled.connect(lambda checked: self.update_disk_preview())
        self.c_disk.currentIndexChanged.connect(self.update_disk_preview)
        self.update_disk_preview()
        adv.addSpacing(12)

        adv.addWidget(self._section_header(4, "sec_encrypt"))
        self.chk_luks = QCheckBox(self.t("luks"))
        self.chk_luks.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lbl_luks_hint = QLabel(self.t("luks_hint"))
        self.lbl_luks_hint.setStyleSheet("color:#94a3b8;font-size:12px;margin-bottom:8px;")
        self.lbl_luks_hint.setWordWrap(True)
        self.lbl_luks_p = self._create_label("luks_p", "font-weight: 600; color: #64748b; margin-top: 10px; margin-bottom: 5px;")
        self.luks_p_wrapper, self.i_luks_p = self._make_password_field(enabled=False)
        self.i_luks_p.setPlaceholderText(self.t("luks_placeholder"))
        def on_luks_toggle(checked):
            self.luks_p_wrapper.setEnabled(checked)
            self.i_luks_p.setEnabled(checked)
            self.luks_p_wrapper.setStyleSheet(
                "QFrame{background:#fff;border:1px solid #d9e1eb;border-radius:12px;}"
                "QFrame:focus-within{border:1px solid #4a78ff;background:#fbfcff;}" if checked
                else "QFrame{background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;}"
            )
        self.chk_luks.toggled.connect(on_luks_toggle)
        self.chk_luks.toggled.connect(self.update_disk_preview)

        adv.addWidget(self.chk_luks)
        adv.addWidget(self.lbl_luks_hint)
        adv.addWidget(self.lbl_luks_p)
        adv.addWidget(self.luks_p_wrapper)

        l.addWidget(card)
        l.addStretch()
        scroll.setWidget(w)
        return scroll

    @staticmethod
    def parse_size(text):
        units = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40, "P": 1 << 50}
        s = str(text or "").strip().replace(",", ".")
        try:
            if s and s[-1].upper() in units:
                return int(float(s[:-1]) * units[s[-1].upper()])
            return int(float(s))
        except ValueError:
            return 0

    @staticmethod
    def fmt_size(b):
        for unit, div in (("TiB", 1 << 40), ("GiB", 1 << 30), ("MiB", 1 << 20)):
            if b >= div:
                v = b / div
                return f"{v:.1f} {unit}" if v < 100 else f"{v:.0f} {unit}"
        return f"{b} B"

    def selected_disk_bytes(self):
        idx = self.c_disk.currentIndex()
        if 0 <= idx < len(self.disks_info):
            return self.parse_size(self.disks_info[idx].get("size"))
        return 0

    def disk_too_small(self):
        return self.selected_disk_bytes() < MIN_DISK_GIB * (1 << 30)

    def auto_root_share(self):
        return root_share_for_gib(self.selected_disk_bytes() / (1 << 30))

    def current_root_share(self):
        if getattr(self, 'rb_split_manual', None) is not None and self.rb_split_manual.isChecked():
            return self.sp_split.value()
        return self.auto_root_share()

    def on_split_mode_changed(self, manual):
        self.sp_split.setEnabled(manual)
        self.sp_split.setVisible(manual)
        self.lbl_split_root.setVisible(manual)
        if manual:
            self.sp_split.setValue(self.auto_root_share())
        self.update_split_hint()
        self.update_disk_preview()

    def update_split_hint(self):
        if not hasattr(self, 'lbl_split_tiers'):
            return
        if self.rb_split_manual.isChecked():
            self.lbl_split_tiers.setText(self.t("split_manual_hint"))
        else:
            self.lbl_split_tiers.setText(self.t("split_tiers"))

    def split_summary_text(self):
        try:
            share = self.current_root_share()
            total = self.selected_disk_bytes()
            esp, boot = 512 << 20, 1024 << 20
            rest = max(0, total - esp - boot)
            root = int(rest * share / 100)
            snap = rest - root
            return f"{share}% / {100 - share}%  ({self.fmt_size(root)} / {self.fmt_size(snap)})"
        except Exception:
            return "—"

    def _make_disk_cards(self):
        box = QVBoxLayout()
        box.setSpacing(10)
        self.disk_cards = []
        for i, d in enumerate(self.disks_info):
            card = QFrame()
            card.setObjectName("disk_card")
            card.setCursor(Qt.CursorShape.PointingHandCursor)
            h = QHBoxLayout(card)
            h.setContentsMargins(16, 12, 16, 12)
            h.setSpacing(14)
            ic = QLabel()
            ic.setFixedSize(42, 42)
            ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
            v = QVBoxLayout()
            v.setSpacing(2)
            nm = QLabel(d.get("model") or "Disk")
            nm.setStyleSheet("font-size:14px;font-weight:700;color:#1e293b;background:transparent;border:none;")
            sub = QLabel(f"/dev/{d['name']}")
            sub.setStyleSheet("font-size:12px;color:#64748b;background:transparent;border:none;")
            v.addWidget(nm)
            v.addWidget(sub)
            sz = QLabel(self.fmt_size(self.parse_size(d.get("size"))))
            sz.setStyleSheet("font-size:16px;font-weight:700;color:#4a78ff;background:transparent;border:none;")
            h.addWidget(ic)
            h.addLayout(v, 1)
            h.addWidget(sz)
            card.mousePressEvent = lambda e, idx=i: self.c_disk.setCurrentIndex(idx)
            self.disk_cards.append((card, ic))
            box.addWidget(card)
        if not self.disks_info:
            empty = QLabel(self.t("ui_disk_none"))
            empty.setProperty("text_key", "ui_disk_none")
            empty.setStyleSheet("color:#b02b2b;font-weight:700;")
            box.addWidget(empty)
        self.c_disk.currentIndexChanged.connect(self.refresh_disk_cards)
        self.refresh_disk_cards()
        return box

    def refresh_disk_cards(self, *_):
        cur = self.c_disk.currentIndex()
        for i, (card, ic) in enumerate(self.disk_cards):
            if i == cur:
                card.setStyleSheet("QFrame#disk_card{background:#f0f5ff;border:2px solid #4a78ff;border-radius:14px;}")
                ic.setStyleSheet("background:#4a78ff;border-radius:12px;border:none;")
                ic.setPixmap(svg_pixmap("hard-drive", "#ffffff", 22, 2))
            else:
                card.setStyleSheet("QFrame#disk_card{background:#ffffff;border:1.5px solid #d9e1eb;border-radius:14px;}"
                                   "QFrame#disk_card:hover{border-color:#4a78ff;}")
                ic.setStyleSheet("background:#eaf0ff;border-radius:12px;border:none;")
                ic.setPixmap(svg_pixmap("hard-drive", "#4a78ff", 22, 2))

    def update_disk_preview(self, *_):
        """Recalculate the layout from the selected disk and filesystem (same proportions the installer really uses)."""
        if not hasattr(self, 'preview_rows') or not hasattr(self, 'rb_ext4'):
            return
        total = self.selected_disk_bytes()
        idx = self.c_disk.currentIndex()
        esp, boot = 512 << 20, 1024 << 20
        rest = max(0, total - esp - boot)
        share = self.current_root_share()
        root = int(rest * share / 100)
        snap = rest - root
        sizes = [esp + boot, root, snap]
        fs = "ext4" if self.rb_ext4.isChecked() else "XFS"
        enc = " · LUKS" if getattr(self, "chk_luks", None) is not None and self.chk_luks.isChecked() else ""
        valid = 0 <= idx < len(self.disks_info) and total > 0

        if hasattr(self, 'btn_adv'):
            self.btn_adv.setText(self.t("ui_advanced"))
        if valid:
            d = self.disks_info[idx]
            label = f"/dev/{d['name']} ({d.get('model') or 'Disk'}, {self.fmt_size(total)})"
            self.lbl_disk_legend.setText(f"/dev/{d['name']} · {d.get('model') or 'Disk'} · {self.fmt_size(total)} · GPT")
            if getattr(self, 'lbl_disk_warn', None):
                self.lbl_disk_warn.setText(self.t("ui_disk_erase").format(disk=label))
            weights = [max(s_, total * 0.06) for s_ in sizes]
        else:
            self.lbl_disk_legend.setText("")
            if getattr(self, 'lbl_disk_warn', None):
                self.lbl_disk_warn.setText(self.t("disk_warn"))
            weights = [1, 1, 1]
        tot_w = sum(weights) or 1
        pct = [s_ / total * 100 if total else 0 for s_ in sizes]
        names = [self.t("ui_part_bootfiles"), self.t("ui_part_root"), self.t("ui_part_snap")]
        for i, seg in enumerate(self.seg_labels):
            self.bar_layout.setStretch(i, max(1, int(weights[i] / tot_w * 1000)))
            seg.setText(f"{self.fmt_size(sizes[i])}" if total else "")
            seg.setToolTip(f"{names[i]} · {pct[i]:.0f}%")
        details = [
            "EFI (FAT32) + /boot (ext4)",
            f"{fs} · /  (LVM thin · {share}%){enc}",
            self.t("ui_part_snap_d"),
        ]
        for i, (name, detail, size) in enumerate(self.preview_rows):
            name.setText(names[i])
            detail.setText(details[i])
            size.setText(f"{self.fmt_size(sizes[i])}  ({'<1' if 0 < pct[i] < 1 else format(pct[i], '.0f')}%)" if total else "—")

        if hasattr(self, 'lbl_disk_small'):
            if total and self.disk_too_small():
                self.lbl_disk_small.setText(self.t("ui_disk_small").format(min=MIN_DISK_GIB))
                self.lbl_disk_small.show()
            else:
                self.lbl_disk_small.hide()

        if hasattr(self, 'lbl_split_info'):
            if total:
                self.lbl_split_info.setText(
                    f"{self.t('split_root')}: {share}% · {self.fmt_size(root)}   |   "
                    f"{self.t('split_vgfree')}: {100 - share}% · {self.fmt_size(snap)}")
            else:
                self.lbl_split_info.setText("—")

    def slugify_username(self, name):
        import unicodedata, re
        n = unicodedata.normalize('NFKD', name).encode('ASCII', 'ignore').decode('utf-8')
        n = n.lower().strip()
        n = re.sub(r'[\s_]+', '-', n)
        n = re.sub(r'[^a-z0-9-]', '', n)
        n = re.sub(r'^[^a-z]+', '', n)
        return n[:32]

    def on_display_name_changed(self, text):
        if not self.user_manually_edited:
            slugified = self.slugify_username(text)
            self.i_user.setText(slugified)

    def on_username_edited(self, text):
        self.user_manually_edited = True

    def create_users_page(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;background:transparent;} QWidget#users_container{background:transparent;}")

        w = QWidget()
        w.setObjectName("users_container")
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 8, 0)
        l.addWidget(self.create_title("step_users"))
        card, cl = self._create_card()

        self.lbl_display_name = self._create_label("display_name")
        self.i_display_name = QLineEdit()
        self.i_display_name.setPlaceholderText(self.t("user_ph"))

        self.lbl_user = self._create_label("user_name")
        self.i_user = QLineEdit()
        self.i_user.setPlaceholderText(self.t("user_ph_slug"))
        self.lbl_user_err = QLabel()
        self.lbl_user_err.setStyleSheet("color: #ef4444; font-size: 12px; margin-bottom: 5px;")
        self.lbl_user_err.setWordWrap(True)
        self.lbl_user_err.hide()

        self.lbl_host = self._create_label("host")
        self.i_host = QLineEdit(self.conf["hostname"])

        self.lbl_pass = self._create_label("pass")
        self.pass_wrapper, self.i_pass = self._make_password_field()
        self.i_pass.setPlaceholderText(self.t("pass_ph"))

        self.pass_strength_bar = QProgressBar()
        self.pass_strength_bar.setFixedHeight(6)
        self.pass_strength_bar.setTextVisible(False)
        self.pass_strength_bar.setValue(0)
        self.pass_strength_bar.hide()

        self.lbl_strength = QLabel()
        self.lbl_strength.setStyleSheet("font-size: 12px; color: #64748b; margin-top: 4px; margin-bottom: 6px;")
        self.lbl_strength.hide()

        self.lbl_pass_c = self._create_label("pass_c")
        self.pass_c_wrapper, self.i_pass_c = self._make_password_field()
        self.i_pass_c.setPlaceholderText(self.t("pass_c_ph"))

        cl.addWidget(self.lbl_display_name)
        cl.addWidget(self.i_display_name)
        cl.addWidget(self.lbl_user)
        cl.addWidget(self.i_user)
        cl.addWidget(self.lbl_user_err)
        cl.addWidget(self.lbl_host)
        cl.addWidget(self.i_host)
        cl.addWidget(self.lbl_pass)
        cl.addWidget(self.pass_wrapper)
        cl.addWidget(self.pass_strength_bar)
        cl.addWidget(self.lbl_strength)
        cl.addWidget(self.lbl_pass_c)
        cl.addWidget(self.pass_c_wrapper)

        self.i_display_name.textChanged.connect(self.on_display_name_changed)
        self.i_user.textEdited.connect(self.on_username_edited)
        self.i_user.textChanged.connect(self.validate_user_fields)
        self.i_host.textChanged.connect(self.validate_user_fields)
        self.i_pass.textChanged.connect(self.update_password_strength)

        l.addWidget(card)
        l.addStretch()
        scroll.setWidget(w)
        return scroll

    def validate_user_fields(self):
        user = self.i_user.text().strip()
        import re
        if user and not re.match(r'^[a-z_][a-z0-9_-]*$', user):
            self.lbl_user_err.setText(self.t("err_user_format"))
            self.lbl_user_err.show()
        else:
            self.lbl_user_err.hide()

    def update_password_strength(self, pwd):
        if not pwd:
            self.pass_strength_bar.setValue(0)
            self.pass_strength_bar.hide()
            self.lbl_strength.setText("")
            self.lbl_strength.hide()
            return

        self.pass_strength_bar.show()
        self.lbl_strength.show()
        score = 0
        if len(pwd) >= 6: score += 20
        if len(pwd) >= 10: score += 20
        if any(c.islower() for c in pwd): score += 20
        if any(c.isupper() for c in pwd): score += 20
        if any(c.isdigit() for c in pwd) or any(not c.isalnum() for c in pwd): score += 20

        self.pass_strength_bar.setValue(score)
        if score < 40:
            self.pass_strength_bar.setStyleSheet("QProgressBar::chunk{background:#ef4444;border-radius:3px;}")
            self.lbl_strength.setText(f"{self.t('lbl_pass_strength')}: <span style='color:#ef4444;font-weight:bold;'>{self.t('weak')}</span>")
        elif score < 80:
            self.pass_strength_bar.setStyleSheet("QProgressBar::chunk{background:#f59e0b;border-radius:3px;}")
            self.lbl_strength.setText(f"{self.t('lbl_pass_strength')}: <span style='color:#f59e0b;font-weight:bold;'>{self.t('medium')}</span>")
        else:
            self.pass_strength_bar.setStyleSheet("QProgressBar::chunk{background:#10b981;border-radius:3px;}")
            self.lbl_strength.setText(f"{self.t('lbl_pass_strength')}: <span style='color:#10b981;font-weight:bold;'>{self.t('strong')}</span>")

    def create_summary_page(self):
        w = QWidget()
        l = QVBoxLayout()
        l.addWidget(self.create_title("step_summary"))

        warn = QFrame()
        warn.setProperty("alert", "danger")
        hl = QHBoxLayout(warn)
        hl.setContentsMargins(14, 12, 14, 12)
        hl.setSpacing(12)
        ic = QLabel()
        ic.setFixedSize(24, 24)
        ic.setPixmap(svg_pixmap("alert-triangle", "#b02b2b", 22, 2))
        self.lbl_sum_warn = QLabel(self.t("summary_warn"))
        self.lbl_sum_warn.setProperty("text_key", "summary_warn")
        self.lbl_sum_warn.setProperty("alert-text", "danger")
        self.lbl_sum_warn.setStyleSheet("font-weight:600;font-size:14px;")
        self.lbl_sum_warn.setWordWrap(True)
        hl.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        hl.addWidget(self.lbl_sum_warn, 1)

        self.lbl_sum_text = QTextEdit()
        self.lbl_sum_text.setReadOnly(True)
        self.lbl_sum_text.setStyleSheet("QTextEdit{border:1px solid #e5ebf3;border-radius:16px;padding:10px 22px;background-color:white;font-size:14px;}")

        l.addWidget(warn)
        l.addSpacing(15)
        l.addWidget(self.lbl_sum_text)
        w.setLayout(l)
        return w

    def detect_hardware_info(self):
        cpu = "Generic x86_64 processor"
        ram = "16 GB"
        if not SIMULATE:
            try:
                with open("/proc/cpuinfo", "r") as f:
                    for line in f:
                        if "model name" in line:
                            cpu = line.split(':')[1].strip()
                            break
            except Exception: pass
            try:
                with open("/proc/meminfo", "r") as f:
                    for line in f:
                        if "MemTotal" in line:
                            kb = int(line.split()[1])
                            ram = f"{round(kb / (1024 * 1024), 1)} GB"
                            break
            except Exception: pass
        return cpu, ram

    def _sum_section(self, color, title, rows):
        body = "".join(
            f"<tr><td width='200' style='color:#64748b;padding:3px 0;'>{esc(str(k))}</td>"
            f"<td style='color:#0f172a;font-weight:600;padding:3px 0;'>{esc(str(v))}</td></tr>"
            for k, v in rows
        )
        return (f"<p style='margin:18px 0 4px 0;color:{color};font-size:12px;font-weight:700;'>{esc(title.upper())}</p>"
                f"<table cellspacing='0' cellpadding='0' width='100%'>{body}</table>")

    def populate_summary(self):
        disp = self.conf.get('display_name', self.conf['user'])
        user_info = f"{disp} ({self.conf['user']})" if disp != self.conf['user'] else self.conf['user']
        extras = self.conf.get('extra_pkgs', '') or self.t("ui_sum_none")
        cpu, ram = self.detect_hardware_info()
        swap_label_key = next((lk for m, lk in self.swap_modes if m == self.conf.get("swap_mode", "zram")), "swap_zram")
        fs_type = "ext4" if self.conf.get("use_ext4") else "xfs"
        on_off = self.t("ui_sum_on") if self.conf['luks'] else self.t("ui_sum_off")

        sections = [
            ("#64748b", self.t("ui_sum_hw"), [(self.t("ui_sum_cpu"), cpu), (self.t("ui_sum_ram"), ram)]),
            ("#4a78ff", self.t("step_location"), [(self.t("locale"), self.sys_locale), (self.t("tz"), self.conf['timezone'])]),
            ("#6366f1", self.t("step_keyboard"), [(self.t("keymap"), self.conf['keymap'])]),
            ("#0ea5e9", self.t("step_desktop"), [(self.t("de"), self.conf['de_name']), (self.t("ui_sum_apps"), extras)]),
            ("#10b981", self.t("step_partitions"), [
                (self.t("ui_sum_disk"), self.c_disk.currentText() or self.conf['disk']),
                (self.t("ui_sum_fs"), fs_type.upper()),
                (self.t("sum_split"), self.split_summary_text()),
                (self.t("ui_sum_enc"), on_off),
                (self.t("ui_sum_swap"), self.t(swap_label_key)),
                (self.t("ui_sum_boot"), self.t("ui_sum_boot_menu")),
            ]),
            ("#8b5cf6", self.t("step_users"), [(self.t("ui_sum_user"), user_info), (self.t("ui_sum_host"), self.conf['hostname'])]),
        ]
        self.lbl_sum_text.setHtml("".join(self._sum_section(c, t, r) for c, t, r in sections))

    def create_install_page(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 0, 0)
        l.setSpacing(16)
        l.addWidget(self.create_title("step_install"))

        self.status_card, scl = self._create_card()
        scl.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(14)
        self.install_spinner = Spinner(32, "#4a78ff", "#dbe4f5", 3)
        self.install_ok = QLabel()
        self.install_ok.setFixedSize(32, 32)
        self.install_ok.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.install_ok.hide()
        self.lbl_phase = QLabel(self.t(PHASE_KEYS[0]))
        self.lbl_phase.setStyleSheet("font-size:18px;font-weight:700;color:#172033;")
        self.lbl_elapsed = QLabel("")
        self.lbl_elapsed.setStyleSheet("font-size:13px;color:#66758d;font-weight:600;")
        top.addWidget(self.install_spinner)
        top.addWidget(self.install_ok)
        top.addWidget(self.lbl_phase, 1)
        top.addWidget(self.lbl_elapsed)
        scl.addLayout(top)

        bar_row = QHBoxLayout()
        bar_row.setSpacing(12)
        self.pbar = QProgressBar()
        self.pbar.setRange(0, 100)
        self.pbar.setValue(0)
        self.pbar.setTextVisible(False)
        self.pbar.setFixedHeight(12)
        self.lbl_pct = QLabel("0%")
        self.lbl_pct.setFixedWidth(46)
        self.lbl_pct.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.lbl_pct.setStyleSheet("font-size:14px;font-weight:700;color:#4a78ff;")
        self.pbar.valueChanged.connect(lambda v: self.lbl_pct.setText(f"{v}%"))
        self.pbar_anim = QPropertyAnimation(self.pbar, b"value", self)
        self.pbar_anim.setDuration(450)
        self.pbar_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        bar_row.addWidget(self.pbar, 1)
        bar_row.addWidget(self.lbl_pct)
        scl.addLayout(bar_row)

        self.lbl_status = QLabel(self.t("installing_prep"))
        self.lbl_status.setStyleSheet("font-size:12px;color:#66758d;")
        scl.addWidget(self.lbl_status)

        chips_row = QHBoxLayout()
        chips_row.setSpacing(10)
        self.phase_chips = []
        for i, key in enumerate(PHASE_KEYS):
            chip = PhaseChip(i + 1, self.t(key))
            self.phase_chips.append(chip)
            chips_row.addWidget(chip, 1)
        scl.addLayout(chips_row)

        self.lbl_wait = QLabel(self.t("ui_install_wait"))
        self.lbl_wait.setProperty("text_key", "ui_install_wait")
        self.lbl_wait.setWordWrap(True)
        self.lbl_wait.setStyleSheet("font-size:12px;color:#94a3b8;")
        scl.addWidget(self.lbl_wait)

        self.elapsed_timer = QTimer(self)
        self.elapsed_timer.timeout.connect(self.tick_elapsed)
        self.install_t0 = time.time()

        self.btn_toggle_log = QPushButton(self.t("view_log"))
        self.btn_toggle_log.setStyleSheet("QPushButton{border:none; background:transparent; color:#4a78ff; font-weight:600; font-size:12px; text-align:left; padding:4px 0;} QPushButton:hover{color:#3868ef;}")
        self.btn_toggle_log.setCursor(Qt.CursorShape.PointingHandCursor)

        self.txt_log = QTextEdit()
        self.txt_log.setProperty("log", "true")
        self.txt_log.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.txt_log.setMinimumHeight(150)
        self.txt_log.setMaximumWidth(780)
        self.txt_log.setReadOnly(True)
        self.txt_log.hide()

        def toggle_log():
            if self.txt_log.isVisible():
                self.txt_log.hide()
                self.btn_toggle_log.setText(self.t("view_log"))
            else:
                self.txt_log.show()
                self.btn_toggle_log.setText(self.t("hide_log"))

        self.btn_toggle_log.clicked.connect(toggle_log)

        self.status_card.setMaximumWidth(780)

        l.addStretch(1)
        l.addWidget(self.status_card, 0, Qt.AlignmentFlag.AlignHCenter)
        l.addWidget(self.btn_toggle_log, 0, Qt.AlignmentFlag.AlignHCenter)
        l.addWidget(self.txt_log, 2, Qt.AlignmentFlag.AlignHCenter)
        l.addStretch(1)
        return w

    def create_finish_page(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 0, 0)

        content = QWidget()
        content.setMaximumWidth(640)
        cl = QVBoxLayout(content)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(8)
        cl.setAlignment(Qt.AlignmentFlag.AlignHCenter)

        badge = QLabel()
        badge.setFixedSize(110, 110)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setPixmap(svg_pixmap("check", "#ffffff", 54, 2.6))
        badge.setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #34d399,stop:1 #059669);border-radius:55px;")

        title = QLabel(self.t("finish_msg"))
        title.setProperty("text_key", "finish_msg")
        title.setProperty("heading", "true")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)

        sub = QLabel(self.t("finish_sub"))
        sub.setProperty("text_key", "finish_sub")
        sub.setProperty("subheading", "true")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)

        hint = QLabel(self.t("ui_finish_hint"))
        hint.setProperty("text_key", "ui_finish_hint")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint.setStyleSheet("font-size:13px;color:#66758d;")

        self.btn_restart = QPushButton(self.get_nav_icon("power"), self.t("restart_now"))
        self.btn_restart.setProperty("primary", "true")
        self.btn_restart.setMinimumHeight(48)
        self.btn_restart.setMinimumWidth(200)
        self.btn_restart.setIconSize(QSize(20, 20))
        self.btn_restart.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_restart.clicked.connect(self.go_next)

        cl.addWidget(badge, 0, Qt.AlignmentFlag.AlignHCenter)
        cl.addSpacing(30)
        cl.addWidget(title)
        cl.addSpacing(2)
        cl.addWidget(sub)
        cl.addSpacing(10)
        cl.addWidget(hint)
        cl.addSpacing(34)
        cl.addWidget(self.btn_restart, 0, Qt.AlignmentFlag.AlignHCenter)

        l.addStretch(5)
        l.addWidget(content, 0, Qt.AlignmentFlag.AlignHCenter)
        l.addStretch(4)
        return w

    def validate_current_page(self):
        idx = self.stack.currentIndex()
        if idx == 1:
            if self.net_ok is not True and not SIMULATE:
                QMessageBox.warning(self, "Error", self.t("net_err"))
                self.run_net_check()
                return False
        elif idx == 2:
            self.sys_locale = self.c_locale.currentText()
            self.conf["timezone"] = self.i_tz.currentText()
        elif idx == 3:
            self.conf["keymap"] = self.c_key.currentText()
        elif idx == 4:
            self.conf["de_name"] = self.c_de.currentText()
            self.conf["de_pkgs"] = self.c_de.currentData()
            app_list = []
            if hasattr(self, 'chk_firefox') and self.chk_firefox.isChecked(): app_list.append("firefox-esr")
            if hasattr(self, 'chk_chromium') and self.chk_chromium.isChecked(): app_list.append("chromium")
            if hasattr(self, 'chk_office') and self.chk_office.isChecked(): app_list.append("libreoffice libreoffice-gtk3")
            if hasattr(self, 'chk_vlc') and self.chk_vlc.isChecked(): app_list.append("vlc")

            driver_list = []
            if hasattr(self, 'chk_nvidia') and self.chk_nvidia.isChecked(): driver_list.append("nvidia-driver")
            if hasattr(self, 'chk_firmware') and self.chk_firmware.isChecked(): driver_list.append("firmware-linux-nonfree")
            if hasattr(self, 'chk_mediatek') and self.chk_mediatek.isChecked(): driver_list.append("firmware-mediatek")

            self.conf["driver_pkgs"] = " ".join(driver_list)
            self.conf["extra_pkgs"] = " ".join(app_list + driver_list)
        elif idx == 5:
            if hasattr(self, 'c_swap'):
                self.conf["swap_mode"] = self.c_swap.currentData() or "zram"
        elif idx == 6:
            if self.c_disk.currentIndex() == -1:
                QMessageBox.warning(self, "Error", self.t("err_disk"))
                return False
            if self.disk_too_small():
                QMessageBox.warning(self, "Error", self.t("ui_disk_small").format(min=MIN_DISK_GIB))
                return False
            if self.chk_luks.isChecked() and not self.i_luks_p.text():
                QMessageBox.warning(self, "Error", self.t("err_luks_pass"))
                return False
            self.conf["disk"] = self.c_disk.currentData()
            self.conf["luks"] = self.chk_luks.isChecked()
            self.conf["luks_pass"] = self.i_luks_p.text()
            self.conf["use_ext4"] = self.rb_ext4.isChecked()
            self.conf["split_mode"] = "manual" if self.rb_split_manual.isChecked() else "auto"
            self.conf["split_root_pct"] = self.current_root_share()
        elif idx == 7:
            display_name = self.i_display_name.text().strip()
            user = self.i_user.text().strip()
            host = self.i_host.text().strip()
            if not user or not host:
                QMessageBox.warning(self, "Error", self.t("err_user"))
                return False
            p1, p2 = self.i_pass.text(), self.i_pass_c.text()
            if not p1 or p1 != p2:
                QMessageBox.warning(self, "Error", self.t("err_pass"))
                return False
            self.conf["display_name"] = display_name or user
            self.conf["user"] = user
            self.conf["hostname"] = host
            self.conf["pass"] = p1
        return True

    def update_progress(self, value):
        self.pbar_anim.stop()
        self.pbar_anim.setStartValue(self.pbar.value())
        self.pbar_anim.setEndValue(value)
        self.pbar_anim.start()
        idx = 0
        for i, th in enumerate(PHASE_THRESHOLDS):
            if value >= th:
                idx = i
        self.set_phase(idx)

    def set_phase(self, idx, all_done=False):
        self.current_phase = idx
        for i, chip in enumerate(self.phase_chips):
            chip.set_state("done" if (all_done or i < idx) else ("active" if i == idx else "pending"))
        if not all_done:
            self.lbl_phase.setText(self.t(PHASE_KEYS[idx]))

    def tick_elapsed(self):
        secs = int(time.time() - self.install_t0)
        self.lbl_elapsed.setText(f"{self.t('ui_elapsed')} {secs // 60:02d}:{secs % 60:02d}")

    def go_next(self):
        idx = self.stack.currentIndex()
        if not self.validate_current_page(): return

        if idx == 7:
            self.populate_summary()
        elif idx in (8, 9):
            self.start_install()
            return
        elif idx == 10:
            if not SIMULATE:
                Sys.run("reboot")
            sys.exit(0)

        self.goto_page(idx + 1)

    def go_back(self):
        idx = self.stack.currentIndex()
        if 0 < idx < 10:
            self.goto_page(idx - 1)

    def goto_page(self, new_idx):
        self.nav_container.setEnabled(False)
        self.overlay.begin()
        def finish():
            self.stack.setCurrentIndex(new_idx)
            self.refresh_nav()
            self.overlay.end()
            self.nav_container.setEnabled(True)
        QTimer.singleShot(380, finish)

    def on_log_msg(self, msg):
        if hasattr(self, 'lbl_status') and msg:
            line = msg.strip().split('\n')[-1]
            if len(line) > 90:
                line = line[:87] + "..."
            self.lbl_status.setText(line)

    def start_install(self):
        self._install_running = True
        self.stack.setCurrentIndex(9)
        self.update_sidebar()
        self.nav_container.hide()

        self.txt_log.clear()
        self.txt_log.hide()
        self.btn_toggle_log.setText(self.t("view_log"))
        self.pbar_anim.stop()
        self.pbar.setValue(0)
        self.lbl_status.setText(self.t("installing_prep"))
        self.lbl_phase.setStyleSheet("font-size:18px;font-weight:700;color:#172033;")
        self.lbl_wait.show()
        self.install_ok.hide()
        self.install_spinner.show()
        self.install_spinner.start()
        self.set_phase(0)
        self.install_t0 = time.time()
        self.tick_elapsed()
        self.elapsed_timer.start(1000)

        self.worker = InstallWorker(self.conf, self.sys_locale)
        self.worker.log_msg.connect(self.txt_log.append)
        self.worker.log_msg.connect(self.on_log_msg)
        self.worker.progress.connect(self.update_progress)
        self.worker.finished.connect(self.install_done)
        self.worker.start()

    def install_done(self, success):
        self._install_running = False
        self.elapsed_timer.stop()
        self.install_spinner.stop()
        self.install_spinner.hide()
        self.pbar_anim.stop()

        if success:
            self.pbar.setValue(100)
            self.set_phase(4, all_done=True)
            self.stack.setCurrentIndex(10)
            self.nav_container.show()
            self.refresh_nav()
        else:
            self.phase_chips[getattr(self, "current_phase", 0)].set_state("failed")
            self.install_ok.setPixmap(svg_pixmap("x-circle", "#dc2626", 30, 2))
            self.install_ok.show()
            self.lbl_phase.setText(self.t("ui_failed"))
            self.lbl_phase.setStyleSheet("font-size:18px;font-weight:700;color:#b02b2b;")
            self.lbl_status.setText(self.t("ui_failed_hint"))
            self.lbl_wait.hide()
            self.txt_log.show()
            self.btn_toggle_log.setText(self.t("hide_log"))
            self.nav_container.show()
            self.refresh_nav()

    def apply_styles(self):
        self.setStyleSheet(load_qss())


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    base_font = QFont()
    base_font.setFamilies(["Inter", "Noto Sans", "Cantarell", "Ubuntu", "DejaVu Sans", "Segoe UI", "Sans Serif"])
    app.setFont(base_font)

    if hasattr(os, "geteuid") and os.geteuid() != 0 and not SIMULATE:
        QMessageBox.critical(None, "Error", "Must run as root.")
        sys.exit(1)

    if not SIMULATE:
        for tool in ["debootstrap", "mkfs.xfs", "mkfs.ext4", "pvcreate", "vgcreate", "lvcreate", "parted", "cryptsetup", "wipefs", "mkfs.vfat", "wget", "efibootmgr"]:
            if not shutil.which(tool):
                QMessageBox.critical(None, "Error", f"Missing tool: {tool}")
                sys.exit(1)

    gui = InstallerGUI()
    gui.apply_styles()
    gui.showFullScreen()
    gui.raise_()
    gui.activateWindow()
    gui.start_splash()

    net_worker = NetCheckWorker()
    gui.net_worker = net_worker

    def on_net(ok):
        gui.refresh_net_status(ok)

    net_worker.result.connect(on_net)
    net_worker.start()
    sys.exit(app.exec())
