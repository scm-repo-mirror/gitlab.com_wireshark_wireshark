#!/usr/bin/env python3
# wbf_viewer.py - Wireshark Binary Format (WBF) Viewer for Python
#
# Copyright (C) 2025 DevAM
#
# SPDX-License-Identifier: GPL-2.0-or-later

"""
WBF Viewer - A Wireshark-style viewer for WBF (Wireshark Binary Format) files
Uses PyQt6 and the wbf_reader module
"""

import sys
import os
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QSplitter, QTableWidget, QTableWidgetItem, QTreeWidget, QTreeWidgetItem,
    QTextEdit, QFileDialog, QStatusBar, QHeaderView, QTableView,
    QAbstractItemView, QDialog, QDialogButtonBox, QListWidget, QListWidgetItem,
    QPushButton, QInputDialog, QHBoxLayout, QProgressDialog, QTabWidget
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QAbstractTableModel, QModelIndex, QVariant
from PyQt6.QtGui import QAction, QFont, QTextCursor, QColor

# Import the WBF reader
from wbf_reader import WBFReader


class PacketTableModel(QAbstractTableModel):
    """High-performance table model for packet list"""
    
    def __init__(self, wbf_file=None, selected_columns=None):
        super().__init__()
        self.wbf_file = wbf_file
        self.selected_columns = selected_columns or []
        self._column_cache = {}  # Cache for column data lookups
        
    def rowCount(self, parent=QModelIndex()):
        if parent.isValid() or not self.wbf_file:
            return 0
        return len(self.wbf_file.packets)
    
    def columnCount(self, parent=QModelIndex()):
        if parent.isValid():
            return 0
        return len(self.selected_columns)
    
    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or not self.wbf_file:
            return QVariant()
        
        row = index.row()
        col = index.column()
        
        if row >= len(self.wbf_file.packets) or col >= len(self.selected_columns):
            return QVariant()
        
        packet = self.wbf_file.packets[row]
        packet_info = packet.packet_info
        col_name = self.selected_columns[col]
        
        if role == Qt.ItemDataRole.DisplayRole:
            # Get column value
            cache_key = (row, col_name)
            if cache_key not in self._column_cache:
                column_data = {}
                if self.wbf_file.header.column_titles and packet_info.columns:
                    for title, value in zip(self.wbf_file.header.column_titles, packet_info.columns):
                        column_data[title] = value
                column_data["No."] = str(packet_info.frame_number)
                self._column_cache[cache_key] = column_data.get(col_name, "")
            
            return self._column_cache[cache_key]
        
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if col_name == "No.":
                return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        
        elif role == Qt.ItemDataRole.ForegroundRole:
            if packet_info.foreground_color is not None:
                r = (packet_info.foreground_color >> 16) & 0xFF
                g = (packet_info.foreground_color >> 8) & 0xFF
                b = packet_info.foreground_color & 0xFF
                return QColor(r, g, b)
        
        elif role == Qt.ItemDataRole.BackgroundRole:
            if packet_info.background_color is not None:
                r = (packet_info.background_color >> 16) & 0xFF
                g = (packet_info.background_color >> 8) & 0xFF
                b = packet_info.background_color & 0xFF
                return QColor(r, g, b)
        
        return QVariant()
    
    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole:
            if orientation == Qt.Orientation.Horizontal:
                if section < len(self.selected_columns):
                    return self.selected_columns[section]
        return QVariant()
    
    def update_data(self, wbf_file, selected_columns):
        """Update the model with new data"""
        self.beginResetModel()
        self.wbf_file = wbf_file
        self.selected_columns = selected_columns
        self._column_cache.clear()
        self.endResetModel()



class WbfLoaderThread(QThread):
    """Thread for loading WBF files without blocking the UI"""
    progress = pyqtSignal(int, int)  # current, total
    finished_loading = pyqtSignal(object)  # WBFFile object
    error_occurred = pyqtSignal(str)  # error message
    
    def __init__(self, file_path):
        super().__init__()
        self.file_path = file_path
        self.should_stop = False
        
    def run(self):
        try:
            reader = WBFReader(self.file_path)
            
            # Open file and read header
            with open(self.file_path, 'rb') as f:
                reader.file = f
                header = reader.read_header()
                column_titles = header.column_titles
                packets = []
                
                # Read packets in chunks
                packet_count = 0
                chunk_size = 1000
                while not self.should_stop:
                    try:
                        frame_number = reader.read_uint32()
                        if frame_number == 0:
                            break
                        
                        packet = reader.read_packet(column_titles, frame_number)
                        packets.append(packet)
                        packet_count += 1
                        
                        # Emit progress every chunk
                        if packet_count % chunk_size == 0:
                            self.progress.emit(packet_count, -1)
                        
                    except (EOFError, Exception):
                        break
            
            # Create WBFFile object
            from wbf_reader import WBFFile
            wbf_file = WBFFile(header=header, packets=packets)
            self.finished_loading.emit(wbf_file)
            
        except Exception as e:
            self.error_occurred.emit(str(e))
    
    def stop(self):
        self.should_stop = True


class ColumnSelectDialog(QDialog):
    """Dialog to select which columns to display in packet list"""
    def __init__(self, all_columns, selected_columns, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Select Columns")
        self.resize(400, 500)
        
        layout = QVBoxLayout(self)
        
        self.list_widget = QListWidget()
        
        # First add selected columns in their current order
        for col in selected_columns:
            item = QListWidgetItem(col)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked)
            self.list_widget.addItem(item)
        
        # Then add unselected columns
        for col in all_columns:
            if col not in selected_columns:
                item = QListWidgetItem(col)
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(Qt.CheckState.Unchecked)
                self.list_widget.addItem(item)
        
        layout.addWidget(self.list_widget)
        
        # Button to add custom column
        button_layout = QHBoxLayout()
        add_button = QPushButton("Add Custom Column...")
        add_button.clicked.connect(self.add_custom_column)
        button_layout.addWidget(add_button)
        button_layout.addStretch()
        layout.addLayout(button_layout)
        
        button_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        button_box.accepted.connect(self.accept)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box)
    
    def add_custom_column(self):
        """Add a custom column name"""
        text, ok = QInputDialog.getText(self, "Custom Column", "Column name:")
        if ok and text:
            # Check if column already exists
            for i in range(self.list_widget.count()):
                if self.list_widget.item(i).text() == text:
                    return  # Already exists
            
            # Add new column
            item = QListWidgetItem(text)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked)
            self.list_widget.addItem(item)
        
    def get_selected_columns(self):
        """Return list of selected column names in the order they appear in the list"""
        selected = []
        for i in range(self.list_widget.count()):
            item = self.list_widget.item(i)
            if item.checkState() == Qt.CheckState.Checked:
                selected.append(item.text())
        return selected


class WbfViewer(QMainWindow):
    """Main window for the WBF Viewer application"""
    
    def __init__(self):
        super().__init__()
        self.wbf_file = None  # WBFFile object from reader
        self.current_file_path = None
        
        # All possible/known columns that can be selected
        self.all_columns = [
            "No.", "Time", "Source", "Destination", "Protocol", "Length", "Info",
            "Source Port", "Destination Port", "Relative Time", "Delta Time",
            "Stream", "TCP Segment", "Acknowledgment Number", "Sequence Number",
            "Window Size", "Checksum", "Flags", "Expert Info"
        ]
        
        # Default selected columns (matching Wireshark)
        self.selected_columns = ["No.", "Time", "Source", "Destination", "Protocol", "Info"]
        
        # Show hidden fields flag (default: False, like Wireshark)
        self.show_hidden_fields = False
        
        # Initialize UI
        self.init_ui()
        
    def init_ui(self):
        """Initialize the user interface"""
        self.setWindowTitle("WBF Viewer")
        self.setGeometry(100, 100, 1400, 900)
        
        # Create central widget with main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        
        # Create main splitter (vertical split)
        main_splitter = QSplitter(Qt.Orientation.Vertical)
        
        # Top section: Packet List
        self.packet_list = self.create_packet_list()
        main_splitter.addWidget(self.packet_list)
        
        # Bottom section: Details and Hex dump (horizontal split)
        details_splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Packet Details Tree
        self.packet_details = self.create_packet_details()
        details_splitter.addWidget(self.packet_details)
        
        # Buffer Tabs (for hex dump of multiple buffers)
        self.buffer_tabs = self.create_buffer_tabs()
        details_splitter.addWidget(self.buffer_tabs)
        
        # Set proportions for details splitter (60/40 split)
        details_splitter.setStretchFactor(0, 3)
        details_splitter.setStretchFactor(1, 2)
        
        main_splitter.addWidget(details_splitter)
        
        # Set proportions for main splitter (40/60 split)
        main_splitter.setStretchFactor(0, 2)
        main_splitter.setStretchFactor(1, 3)
        
        main_layout.addWidget(main_splitter)
        
        # Create menu bar (after widgets exist)
        self.create_menu_bar()
        
        # Create status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")
        
    def create_menu_bar(self):
        """Create the menu bar"""
        menubar = self.menuBar()
        
        # File menu
        file_menu = menubar.addMenu("&File")
        
        open_action = QAction("&Open...", self)
        open_action.setShortcut("Ctrl+O")
        open_action.triggered.connect(self.open_file)
        file_menu.addAction(open_action)
        
        file_menu.addSeparator()
        
        exit_action = QAction("E&xit", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # View menu
        view_menu = menubar.addMenu("&View")
        
        expand_all_action = QAction("&Expand All", self)
        expand_all_action.triggered.connect(lambda: self.packet_details.expandAll())
        view_menu.addAction(expand_all_action)
        
        collapse_all_action = QAction("&Collapse All", self)
        collapse_all_action.triggered.connect(lambda: self.packet_details.collapseAll())
        view_menu.addAction(collapse_all_action)
        
        view_menu.addSeparator()
        
        columns_action = QAction("Select Columns...", self)
        columns_action.triggered.connect(self.select_columns)
        view_menu.addAction(columns_action)
        
        view_menu.addSeparator()
        
        # Show hidden fields option (checkable)
        self.show_hidden_action = QAction("Show Hidden Fields", self)
        self.show_hidden_action.setCheckable(True)
        self.show_hidden_action.setChecked(self.show_hidden_fields)
        self.show_hidden_action.triggered.connect(self.toggle_show_hidden_fields)
        view_menu.addAction(self.show_hidden_action)
        
    def toggle_show_hidden_fields(self):
        """Toggle visibility of hidden fields and refresh current packet"""
        self.show_hidden_fields = self.show_hidden_action.isChecked()
        
        # Refresh the currently displayed packet details
        selected_indexes = self.packet_list.selectedIndexes()
        if self.wbf_file and selected_indexes:
            current_row = selected_indexes[0].row()
            packet = self.wbf_file.packets[current_row]
            self.display_packet_details(packet)
    
    def select_columns(self):
        """Show dialog to select which columns to display"""
        # Build list of all available columns
        available_columns = set(self.all_columns)
        
        # If a file is loaded, add columns from file
        if self.wbf_file and self.wbf_file.header.column_titles:
            available_columns.update(self.wbf_file.header.column_titles)
        
        available_columns = sorted(list(available_columns))
        
        dlg = ColumnSelectDialog(available_columns, self.selected_columns, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.selected_columns = dlg.get_selected_columns()
            
            # Update all_columns to include any new columns from selection
            self.all_columns = sorted(list(set(self.all_columns) | set(self.selected_columns)))
            
            # Repopulate if file is loaded (this will update the model with new columns)
            if self.wbf_file:
                self.populate_packet_list()
        
    def create_packet_list(self):
        """Create the packet list table widget"""
        # Use QTableView with custom model for much better performance
        table = QTableView()
        
        # Create and set the model
        self.packet_model = PacketTableModel(self.wbf_file, self.selected_columns)
        table.setModel(self.packet_model)
        
        # Set column widths - adapt to number of columns
        header = table.horizontalHeader()
        for i in range(len(self.selected_columns)):
            if i < len(self.selected_columns) - 1:
                header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
            else:
                # Last column stretches
                header.setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch)
        
        # Set selection behavior
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        
        # Connect selection changed signal
        table.selectionModel().selectionChanged.connect(self.on_packet_selected)
        
        # Set font
        font = QFont("Consolas", 9)
        table.setFont(font)
        
        return table
        
    def create_packet_details(self):
        """Create the packet details tree widget"""
        tree = QTreeWidget()
        tree.setHeaderLabel("Packet Details")
        tree.setFont(QFont("Consolas", 9))
        
        # Connect item selection to hex dump highlighting
        tree.itemSelectionChanged.connect(self.on_detail_selected)
        
        return tree
        
    def create_buffer_tabs(self):
        """Create tab widget for buffer hex dumps"""
        tab_widget = QTabWidget()
        tab_widget.setFont(QFont("Consolas", 9))
        return tab_widget
        
    def open_file(self):
        """Open a WBF file"""
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open WBF File",
            "",
            "WBF Files (*.wbf);;All Files (*.*)"
        )
        
        if file_path:
            self.load_wbf_file(file_path)
            
    def load_wbf_file(self, file_path):
        """Load and parse a WBF file asynchronously"""
        # Create progress dialog
        self.progress_dialog = QProgressDialog("Loading WBF file...", "Stop", 0, 0, self)
        self.progress_dialog.setWindowTitle("Loading")
        self.progress_dialog.setWindowModality(Qt.WindowModality.WindowModal)
        self.progress_dialog.setMinimumDuration(0)
        self.progress_dialog.setValue(0)
        
        # Create and start loader thread
        self.loader_thread = WbfLoaderThread(file_path)
        self.loader_thread.progress.connect(self.on_load_progress)
        self.loader_thread.finished_loading.connect(self.on_load_finished)
        self.loader_thread.error_occurred.connect(self.on_load_error)
        self.progress_dialog.canceled.connect(self.on_load_canceled)
        
        self.current_file_path = file_path
        self.loader_thread.start()
    
    def on_load_progress(self, current, total):
        """Update progress during loading"""
        if total > 0:
            self.progress_dialog.setMaximum(total)
            self.progress_dialog.setValue(current)
        self.progress_dialog.setLabelText(f"Loading packets... ({current} packets)")
    
    def on_load_finished(self, wbf_file):
        """Called when loading is complete"""
        self.wbf_file = wbf_file
        self.progress_dialog.close()
        
        # Update all_columns if file has new column definitions
        if self.wbf_file.header.column_titles:
            # Add file columns to known columns (but don't change selection)
            all_columns = set(self.all_columns)
            all_columns.update(self.wbf_file.header.column_titles)
            self.all_columns = sorted(list(all_columns))
        
        # Keep current selected_columns - just populate with available data
        # Populate the packet list
        self.populate_packet_list()
        
        self.status_bar.showMessage(
            f"Loaded {len(self.wbf_file.packets)} packets from {os.path.basename(self.current_file_path)}"
        )
    
    def on_load_error(self, error_msg):
        """Called when an error occurs during loading"""
        self.progress_dialog.close()
        self.status_bar.showMessage(f"Error loading file: {error_msg}")
        import traceback
        traceback.print_exc()
    
    def on_load_canceled(self):
        """Called when user cancels loading"""
        if hasattr(self, 'loader_thread') and self.loader_thread.isRunning():
            self.loader_thread.stop()
            self.loader_thread.wait()
        self.status_bar.showMessage("Loading canceled")
            
    def populate_packet_list(self):
        """Populate the packet list table with packet data"""
        if not self.wbf_file:
            return
        
        # Simply update the model - no need for slow row-by-row population!
        self.packet_model.update_data(self.wbf_file, self.selected_columns)
        
        # Update column resize modes
        header = self.packet_list.horizontalHeader()
        for i in range(len(self.selected_columns)):
            if i < len(self.selected_columns) - 1:
                header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
            else:
                header.setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch)
            
    def on_packet_selected(self):
        """Handle packet selection in the packet list"""
        if not self.wbf_file:
            return
        
        # Get selected row from QTableView
        selected_indexes = self.packet_list.selectedIndexes()
        if not selected_indexes:
            return
            
        row = selected_indexes[0].row()
        if 0 <= row < len(self.wbf_file.packets):
            packet = self.wbf_file.packets[row]
            self.display_packet_details(packet)
            self.display_hex_dump(packet)
            
    def display_packet_details(self, packet):
        """Display packet details in the tree widget"""
        self.packet_details.clear()
        
        # Build the tree from protocols
        for protocol in packet.protocols:
            self.add_field_to_tree(self.packet_details, protocol)
            
    def add_field_to_tree(self, parent, field):
        """Recursively add field to tree"""
        # Skip hidden fields unless "Show Hidden Fields" is enabled
        if field.hidden and not self.show_hidden_fields:
            return
        
        item = QTreeWidgetItem(parent)
        
        # Format display text based on field type and value
        display_text = field.display_name
        
        if field.representation:
            # Use the representation string if available (best option)
            display_text = f"{field.display_name}: {field.representation}"
        elif field.value is not None and field.value != '':
            # Format value based on type
            value_str = self.format_field_value(field.value, field.field_type)
            if value_str:
                display_text = f"{field.display_name}: {value_str}"
        
        # Apply Wireshark-style formatting:
        # - Hidden fields: <...> (angle brackets)
        # - Generated fields: [...] (square brackets)
        if field.hidden:
            display_text = f"<{display_text}>"
        elif field.generated:
            display_text = f"[{display_text}]"
        
        item.setText(0, display_text)
        
        # Store buffer reference for hex highlighting
        if field.buffer_reference and field.buffer_reference.buffer_index != 0:
            item.setData(0, Qt.ItemDataRole.UserRole, {
                'buffer_index': field.buffer_reference.buffer_index,
                'buffer_position': field.buffer_reference.buffer_position,
                'buffer_length': field.buffer_reference.buffer_length
            })
        
        # Add children recursively
        for child in field.children:
            self.add_field_to_tree(item, child)
    
    def format_field_value(self, value, field_type):
        """Format field value for display"""
        if value is None or value == '':
            return ''
        
        # Import WBF types for comparison
        from wbf_reader import (
            WBF_TYPE_IPv4, WBF_TYPE_IPv6, WBF_TYPE_MAC48, WBF_TYPE_GUID,
            format_ipv4, format_ipv6, format_mac48, format_guid
        )
        
        # Handle special network types
        if field_type == WBF_TYPE_IPv4 and isinstance(value, int):
            return format_ipv4(value)
        elif field_type == WBF_TYPE_IPv6 and isinstance(value, bytes):
            return format_ipv6(value)
        elif field_type == WBF_TYPE_MAC48 and isinstance(value, bytes):
            return format_mac48(value)
        elif field_type == WBF_TYPE_GUID and isinstance(value, bytes):
            return format_guid(value)
        
        # Handle different value types
        if isinstance(value, bytes):
            # Show bytes as hex string
            if len(value) <= 16:
                return value.hex(':').upper()
            else:
                return f"{value[:16].hex(':').upper()}... ({len(value)} bytes)"
        elif isinstance(value, (list, tuple)):
            # Handle tuples (e.g., timestamps)
            if len(value) == 2:
                return f"{value[0]}.{value[1]:09d}"
            return str(value)
        elif isinstance(value, dict):
            # Complex objects - don't show value
            return ''
        elif isinstance(value, bool):
            return "True" if value else "False"
        elif isinstance(value, (int, float)):
            # Show numeric values
            return str(value)
        elif isinstance(value, str):
            # String values
            if len(value) > 100:
                return f"{value[:100]}..."
            return value
        else:
            return str(value)

    def display_hex_dump(self, packet):
        """Display hex dump of packet data in tabs"""
        # Clear existing tabs
        self.buffer_tabs.clear()
        
        packet_info = packet.packet_info
        
        if not packet_info.buffers:
            # Create a single tab with message
            text_edit = QTextEdit()
            text_edit.setReadOnly(True)
            text_edit.setFont(QFont("Consolas", 9))
            text_edit.setText("No buffer data available")
            self.buffer_tabs.addTab(text_edit, "No Data")
            return
        
        # Create a tab for each buffer
        for buffer_index, buffer_data in enumerate(packet_info.buffers, start=1):
            text_edit = QTextEdit()
            text_edit.setReadOnly(True)
            text_edit.setFont(QFont("Consolas", 9))
            text_edit.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
            
            hex_text = self.format_hex_dump(buffer_data)
            text_edit.setText(hex_text)
            
            # Store buffer index for later reference (1-based)
            text_edit.setProperty("buffer_index", buffer_index)
            
            # Tab name
            if buffer_index == 1:
                tab_name = f"Frame ({len(buffer_data)} bytes)"
            else:
                tab_name = f"Buffer {buffer_index} ({len(buffer_data)} bytes)"
            
            self.buffer_tabs.addTab(text_edit, tab_name)
        
    def format_hex_dump(self, data):
        """Format byte data as Wireshark-style hex dump"""
        if isinstance(data, str):
            # Convert hex string to bytes
            data = bytes.fromhex(data.replace(' ', ''))
        
        lines = []
        for offset in range(0, len(data), 16):
            chunk = data[offset:offset+16]
            
            # Offset
            offset_str = f"{offset:04x}"
            
            # Hex bytes (two groups of 8)
            hex_parts = []
            for i in range(0, 16, 8):
                hex_group = ' '.join(f"{b:02x}" for b in chunk[i:i+8])
                hex_parts.append(hex_group.ljust(23))
            hex_str = '  '.join(hex_parts)
            
            # ASCII representation
            ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            
            lines.append(f"{offset_str}  {hex_str}  {ascii_str}")
        
        return '\n'.join(lines)
        
    def on_detail_selected(self):
        """Handle selection in packet details tree"""
        selected_items = self.packet_details.selectedItems()
        if not selected_items:
            return
            
        item = selected_items[0]
        buffer_ref = item.data(0, Qt.ItemDataRole.UserRole)
        
        if buffer_ref and isinstance(buffer_ref, dict):
            buffer_index = buffer_ref.get('buffer_index', 0)
            buffer_position = buffer_ref.get('buffer_position', 0)
            buffer_length = buffer_ref.get('buffer_length', 0)
            
            if buffer_position != 0 and buffer_index != 0:
                # Switch to correct buffer tab (buffer_index is 1-based, tab index is 0-based)
                tab_index = buffer_index - 1
                if tab_index < self.buffer_tabs.count():
                    self.buffer_tabs.setCurrentIndex(tab_index)
                    self.highlight_hex_range(buffer_index, buffer_position, buffer_length)
            
    def highlight_hex_range(self, buffer_index, start, length):
        """Highlight a byte range in the hex dump"""
        if length == 0:
            return
        
        # Get the text edit for the specified buffer
        if buffer_index >= self.buffer_tabs.count():
            return
        
        text_edit = self.buffer_tabs.widget(buffer_index)
        if not isinstance(text_edit, QTextEdit):
            return
        
        cursor = text_edit.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.Start)
        
        # Calculate line and position
        line = start // 16
        pos_in_line = start % 16
        
        # Move to the correct line
        for _ in range(line):
            cursor.movePosition(QTextCursor.MoveOperation.Down)
        
        # Calculate character position in hex area
        # Format: "0000  00 11 22 33 44 55 66 77  88 99 aa bb cc dd ee ff  ................"
        # Offset: 6 chars, then groups of hex bytes
        char_pos = 6 + (pos_in_line * 3)
        if pos_in_line >= 8:
            char_pos += 2  # Extra spaces between groups
        
        cursor.movePosition(QTextCursor.MoveOperation.Right, QTextCursor.MoveMode.MoveAnchor, char_pos)
        
        # Select the range
        chars_to_select = min(length, 16 - pos_in_line) * 3 - 1
        if pos_in_line < 8 and pos_in_line + length > 8:
            chars_to_select += 2  # Account for group separator
        
        cursor.movePosition(QTextCursor.MoveOperation.Right, QTextCursor.MoveMode.KeepAnchor, chars_to_select)
        
        text_edit.setTextCursor(cursor)


def main():
    """Main entry point"""
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle('Fusion')
    
    viewer = WbfViewer()
    viewer.show()
    
    # If a file is provided as argument, open it
    if len(sys.argv) > 1:
        viewer.load_wbf_file(sys.argv[1])
    
    sys.exit(app.exec())


if __name__ == '__main__':
    main()

