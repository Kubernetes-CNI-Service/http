"""Portable Excel runtime: public Python dependencies, no desktop SDK."""
import re
from copy import copy
from math import ceil
from unicodedata import east_asian_width
from openpyxl import Workbook
from openpyxl.cell import Cell
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side, Protection
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.worksheet.table import Table, TableStyleInfo
from openpyxl.worksheet.worksheet import Worksheet

STREAM_ROWS = 10000


def write_workbook(data, destination):
    streaming = any(len(s['rows']) >= STREAM_ROWS for s in data['sheets'])
    workbook = Workbook(write_only=streaming)
    if not streaming:
        workbook.remove(workbook.active)
    presentation = data.get('presentation', False)
    table_borders = data.get('table_borders', presentation)
    ink, green = '243B32', '76B900'
    body_font = Font(name='Arial', size=11, color=ink)
    body_alignment = Alignment(vertical='center')
    table_edge = Side(style='thin', color='CBD5CE')
    table_border = Border(left=table_edge, right=table_edge, top=table_edge, bottom=table_edge)
    styles = {}

    def body_style(sheet, horizontal, integer, editable, unlocked, quoted):
        key = horizontal, integer, editable, unlocked, quoted
        if key not in styles:
            sample = Cell(sheet)
            sample.font = body_font
            sample.alignment = (Alignment(horizontal=horizontal, vertical='center', wrap_text=True, indent=1)
                                if presentation else body_alignment)
            if table_borders:
                sample.border = table_border
            if integer:
                sample.number_format = '0'
            if editable:
                sample.fill = PatternFill('solid', fgColor='FFF3CC')
            if unlocked:
                sample.protection = Protection(locked=False)
            if quoted:
                sample.quotePrefix = True
            styles[key] = sample._style
        # Copy the registered style array once, avoiding repeated descriptor
        # hashing for every font, border and alignment on million-cell LLDs.
        return copy(styles[key])

    for definition in data['sheets']:
        name, rows, headers = definition['name'], definition['rows'], definition['headers']
        # Format the short header normally, then append body cells without retaining them.
        sheet = Worksheet(workbook, name) if streaming else workbook.create_sheet(name)
        sheet.sheet_view.showGridLines = False
        editable_columns = set(definition.get('editable_columns', ()))
        centered_columns = set(definition.get('centered_columns', ()))
        sheet.sheet_properties.tabColor = 'D6AD48' if definition.get('editable') or editable_columns else green
        columns, end = len(headers), max(7, len(rows) + 6)
        for row in sheet.iter_rows(min_row=1, max_row=6, max_col=columns):
            for cell in row:
                cell.font = body_font
                cell.alignment = body_alignment
            sheet.row_dimensions[row[0].row].height = 23
        for index, width in enumerate(definition['widths'], 1):
            sheet.column_dimensions[get_column_letter(index)].width = width
        sheet['A2'] = definition['title']
        sheet['A2'].font = Font(name='Arial', size=16, bold=True, color=ink)
        if presentation:
            sheet.merge_cells(start_row=2, start_column=1, end_row=2, end_column=columns)
        sheet.row_dimensions[2].height = 34
        for cell in sheet[2][:columns]:
            cell.border = Border(bottom=Side(style='medium', color=green))
        sheet.merge_cells(start_row=3, start_column=1, end_row=4, end_column=columns)
        sheet['A3'] = definition['note']
        sheet['A3'].font = Font(name='Arial', size=10, color='66786A')
        sheet['A3'].alignment = Alignment(vertical='center', wrap_text=True)
        sheet.row_dimensions[3].height = sheet.row_dimensions[4].height = 24
        if presentation:
            sheet.row_dimensions[3].height = 20
            sheet.row_dimensions[4].height = 8
        for column, value in enumerate(headers, 1):
            cell = sheet.cell(6, column, value)
            cell.font = Font(name='Arial', size=11, bold=True, color='FFFFFF')
            cell.fill = PatternFill('solid', fgColor=ink)
            cell.alignment = Alignment(horizontal='center', vertical='center')
            if table_borders:
                cell.border = Border(right=Side(style='thin', color='FFFFFF'))
        sheet.row_dimensions[6].height = 29
        editable = [(definition.get('editable') and (name != 'Fabric' or column > 1))
                    or header in editable_columns for column, header in enumerate(headers, 1)]
        unlocked = [header in editable_columns for header in headers]
        centered = [header in centered_columns for header in headers]
        usable_widths = [max(1, width - 3) for width in definition['widths']]
        if not rows:
            # Keep the same empty table footprint as the normal rectangular path.
            for cell in sheet[7][:columns]:
                cell.font = body_font
                cell.alignment = body_alignment
            sheet.row_dimensions[7].height = 23
        if streaming:
            header = sheet
            sheet = workbook.create_sheet(name)
            sheet.sheet_view.showGridLines = False
            sheet.sheet_properties = header.sheet_properties
            if presentation:
                sheet.sheet_properties.pageSetUpPr.fitToPage = True
            sheet.column_dimensions = header.column_dimensions
            sheet.row_dimensions = header.row_dimensions
            sheet.merged_cells = header.merged_cells
            sheet.sheet_format.defaultRowHeight = 23
            for line in header.iter_rows(max_row=6 if rows else 7, max_col=columns):
                sheet.append([cell if isinstance(cell,Cell) else None for cell in line])
        for index, row in enumerate(rows, 7):
            output = []
            lines = 1
            for column in range(1, columns + 1):
                value = row[column-1] if column <= len(row) else None
                cell = Cell(sheet, row=index, column=column, value=value) if streaming else sheet.cell(index, column, value)
                if streaming:
                    output.append(cell)
                quoted = isinstance(value, str) and value.startswith('=')
                if isinstance(value, str):
                    cell.data_type = 's'
                horizontal = ('center' if centered[column-1] else
                              'right' if isinstance(value, (int, float)) else 'left') if presentation else None
                cell._style = body_style(sheet, horizontal, type(value) is int,
                                         editable[column-1], unlocked[column-1], quoted)
                if presentation:
                    text = str(value or '')
                    width = len(text) if text.isascii() else sum(2 if east_asian_width(c) in ('W', 'F') else 1 for c in text)
                    lines = max(lines, ceil(width / usable_widths[column-1]))
            if presentation or not streaming:
                sheet.row_dimensions[index].height = max(23, lines * 16 + 6) if presentation else 23
            if streaming:
                sheet.append(output)
        if rows:
            table = Table(displayName='LLD' + re.sub(r'[^A-Za-z0-9_]', '', name),
                          ref=f'A6:{get_column_letter(columns)}{len(rows)+6}')
            table.tableStyleInfo = TableStyleInfo(name='TableStyleLight1', showRowStripes=True)
            if streaming:
                # Write-only sheets cannot infer column labels by reading the header back.
                table._initialise_columns()
                for column, label in zip(table.tableColumns, headers):
                    column.name = str(label)
                sheet.tables.add(table)
            else:
                sheet.add_table(table)
        if not presentation and not definition.get('editable'):
            sheet.protection.sheet = True
            sheet.protection.autoFilter = False
        if name in ('Fabric', 'Parameters'):
            for index, row in enumerate(rows, 7):
                parameter = row[0] if name == 'Fabric' else row[2]
                choices = data['choices'].get(parameter) if name == 'Fabric' or parameter in (
                    'bgp_multipaths', 'tenant_bgp_multipaths', 'telemetry_enabled') else None
                if choices:
                    validation = DataValidation(type='list', formula1='"' + ','.join(choices) + '"',
                                                showDropDown=False, showErrorMessage=True)
                    validation.errorTitle = 'Unsupported value'
                    validation.error = 'Select a supported value from the list.'
                    sheet.data_validations.append(validation)
                    validation.add(('B' if name == 'Fabric' else 'D')+str(index))
        if presentation:
            sheet.print_title_rows = '1:6'
            sheet.print_options.horizontalCentered = True
            sheet.sheet_properties.pageSetUpPr.fitToPage = True
            sheet.page_setup.orientation = 'portrait' if columns <= 5 else 'landscape'
            sheet.page_setup.paperSize = Worksheet.PAPERSIZE_A4 if columns <= 5 else Worksheet.PAPERSIZE_A3
            sheet.page_setup.fitToWidth, sheet.page_setup.fitToHeight = 1, 0
            sheet.print_area = f'A1:{get_column_letter(columns)}{end}'
    if 'metadata' in data:
        metadata = workbook.create_sheet('_SPX')
        for row in data['metadata']:
            metadata.append(row)
        metadata.sheet_state = 'hidden'
        metadata.protection.sheet = True
    temporary = destination.with_suffix('.xlsx.partial')
    try:
        workbook.save(temporary)
        temporary.replace(destination)
    finally:
        workbook.close()
        temporary.unlink(missing_ok=True)
