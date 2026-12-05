"""Update all fields (TOC, List of Figures, List of Tables) via Word COM and export PDF."""
import win32com.client
import os

docx_path = r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Updated.docx"
pdf_path = r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Updated.pdf"

word = win32com.client.Dispatch("Word.Application")
word.Visible = False
word.DisplayAlerts = 0
try:
    doc = word.Documents.Open(docx_path, ReadOnly=False)
    for story in doc.StoryRanges:
        s = story
        while s is not None:
            s.Fields.Update()
            s = s.NextStoryRange
    for toc in doc.TablesOfContents:
        toc.Update()
    doc.Repaginate()
    doc.Save()
    doc.ExportAsFixedFormat(pdf_path, 17)  # 17 = wdExportFormatPDF
    pages = doc.ComputeStatistics(2)  # 2 = wdStatisticPages
    words = doc.ComputeStatistics(0)  # 0 = wdStatisticWords
    print("pages:", pages, "| word total (doc):", words)
    doc.Close(False)
finally:
    word.Quit()
print("pdf:", os.path.exists(pdf_path), os.path.getsize(pdf_path))
